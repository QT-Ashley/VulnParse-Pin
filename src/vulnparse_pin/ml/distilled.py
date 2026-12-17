# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Deterministic pure-Python sparse feature vectorizer, trainer, and distilled evaluator."""

from __future__ import annotations

import heapq
import math
import re
import threading
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from vulnparse_pin.ml.calibration import _require_finite_float, evaluate_calibration, fit_platt_scaler, sigmoid
from vulnparse_pin.ml.registry import LoadedModelArtifact

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_\-\./]{1,47}")
_NEGATION_CUES = frozenset({
    "not",
    "no",
    "never",
    "without",
    "false",
    "mitigated",
    "patched",
    "fixed",
    "unaffected",
    "non",
    "cannot",
    "cant",
    "isnt",
    "doesnt",
    "didnt",
    "wont",
    "disabled",
    "blocked",
    "remediated",
    "immune",
    "impossible",
    "prevented",
})
_NEGATION_BOUNDARY_RE = re.compile(r"[.;!?\n]")
_NEGATION_WINDOW = 4


def _coerce_binary_label(raw: Any, *, label_name: str) -> int:
    """Coerce a binary training/eval label while preserving bools and rejecting NaN/Inf."""
    if raw is None:
        return 0
    if isinstance(raw, bool):
        return 1 if raw else 0
    if isinstance(raw, (int, float)):
        fval = float(raw)
        if not math.isfinite(fval):
            raise ValueError(f"Non-finite label value for '{label_name}': {raw!r}.")
        return 1 if fval > 0.0 else 0
    raise ValueError(f"Invalid label value for '{label_name}': {raw!r}.")


def _require_positive_int(val: Any, *, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 1:
        raise ValueError(f"{name} must be a positive integer, got {val!r}.")
    return val


def extract_sparse_features(
    text: str = "",
    *,
    numeric_features: Optional[Mapping[str, float]] = None,
    structured_tokens: Sequence[str] = (),
) -> Dict[str, float]:
    """
    Extract deterministic sparse features:
      - unigrams (`tok`)
      - negation-window markers (`neg:tok` when preceded within window by negation cue)
      - signed bigrams (`bg:tok1_tok2` or `neg_bg:tok1_tok2`)
      - structured tokens (`tag:tok`)
      - numeric primitives (`num:key`)
    """
    feats: Dict[str, float] = {}
    if text:
        low = text.lower()
        # Split into clauses at sentence boundaries so negation does not bleed across sentences
        for clause in _NEGATION_BOUNDARY_RE.split(low):
            raw_tokens = _TOKEN_RE.findall(clause)
            if not raw_tokens:
                continue
            neg_remaining = 0
            prev_tok: Optional[str] = None
            prev_neg = False
            for tok in raw_tokens:
                is_cue = tok in _NEGATION_CUES
                if is_cue:
                    neg_remaining = _NEGATION_WINDOW
                    feats[tok] = 1.0
                    prev_tok = tok
                    prev_neg = True
                    continue

                is_neg = neg_remaining > 0
                if is_neg:
                    feats[f"neg:{tok}"] = 1.0
                    neg_remaining -= 1
                else:
                    feats[tok] = 1.0

                if prev_tok is not None:
                    bg_prefix = "neg_bg:" if (is_neg or prev_neg) else "bg:"
                    feats[f"{bg_prefix}{prev_tok}_{tok}"] = 1.0

                prev_tok = tok
                prev_neg = is_neg

    for stok in structured_tokens:
        s_clean = str(stok or "").strip().lower()
        if s_clean:
            feats[f"tag:{s_clean}"] = 1.0

    if numeric_features:
        for key, val in numeric_features.items():
            fval = _require_finite_float(val, name=f"numeric_features[{key!r}]")
            if abs(fval) < 1e-12:
                continue
            feats[f"num:{key}"] = fval

    return feats


def extract_text_only_features_fast(text: str) -> Dict[str, float]:
    """Fast-path sparse text vectorizer optimized for high-throughput signature evaluation."""
    if not text:
        return {}
    feats: Dict[str, float] = {}
    low = text.lower()
    neg_cues = _NEGATION_CUES
    findall = _TOKEN_RE.findall
    for clause in _NEGATION_BOUNDARY_RE.split(low):
        raw_tokens = findall(clause)
        if not raw_tokens:
            continue
        neg_remaining = 0
        prev_tok: Optional[str] = None
        prev_neg = False
        for tok in raw_tokens:
            if tok in neg_cues:
                neg_remaining = _NEGATION_WINDOW
                feats[tok] = 1.0
                prev_tok = tok
                prev_neg = True
                continue
            if neg_remaining > 0:
                feats[f"neg:{tok}"] = 1.0
                neg_remaining -= 1
                is_neg = True
            else:
                feats[tok] = 1.0
                is_neg = False
            if prev_tok is not None:
                if is_neg or prev_neg:
                    feats[f"neg_bg:{prev_tok}_{tok}"] = 1.0
                else:
                    feats[f"bg:{prev_tok}_{tok}"] = 1.0
            prev_tok = tok
            prev_neg = is_neg
    return feats


class DistilledLinearModel:
    """
    Calibrated sparse multi-label / binary L2-logistic + Platt sigmoid evaluator.
    Supports signature memoization (<50ms for 10k distinct signatures) and optional ONNX session.
    """

    def __init__(self, artifact: LoadedModelArtifact) -> None:
        self.artifact = artifact
        payload = artifact.payload
        self.model_id: str = artifact.model_id
        self.version: str = artifact.version
        self.task: str = artifact.task
        raw_labels = payload.get("labels")
        if not isinstance(raw_labels, (list, tuple)) or not raw_labels:
            raise ValueError(f"Model '{self.model_id}' is missing 'labels'.")
        clean_labels: List[str] = []
        for idx, lbl in enumerate(raw_labels):
            if not isinstance(lbl, str) or not lbl.strip():
                raise ValueError(f"Model '{self.model_id}' label at index {idx} must be a non-empty string.")
            clean_labels.append(lbl)
        self.labels: Tuple[str, ...] = tuple(clean_labels)

        raw_models = payload.get("models")
        if not isinstance(raw_models, Mapping):
            raise ValueError(f"Model '{self.model_id}' is missing 'models' weight table.")

        label_specs_list: List[Tuple[str, float, float, float, Dict[str, float]]] = []
        for lbl in self.labels:
            spec = raw_models.get(lbl)
            if not isinstance(spec, Mapping):
                raise ValueError(f"Model '{self.model_id}' is missing valid weight spec for label '{lbl}'.")
            bias_val = _require_finite_float(spec.get("bias", 0.0), name=f"models[{lbl!r}].bias")
            if "platt" in spec:
                raw_platt = spec["platt"]
                if not isinstance(raw_platt, Mapping):
                    raise ValueError(f"Model '{self.model_id}' platt block for '{lbl}' must be a mapping.")
                platt_a = _require_finite_float(raw_platt.get("a", 1.0), name=f"models[{lbl!r}].platt.a")
                platt_b = _require_finite_float(raw_platt.get("b", 0.0), name=f"models[{lbl!r}].platt.b")
            else:
                platt_a = 1.0
                platt_b = 0.0
            if "weights" in spec:
                raw_weights = spec["weights"]
                if not isinstance(raw_weights, Mapping):
                    raise ValueError(f"Model '{self.model_id}' weights for '{lbl}' must be a mapping.")
                weights_dict: Dict[str, float] = {}
                for wk, wv in raw_weights.items():
                    if not isinstance(wk, str) or not wk:
                        raise ValueError(f"Model '{self.model_id}' weight key for '{lbl}' must be a non-empty string.")
                    weights_dict[wk] = _require_finite_float(wv, name=f"models[{lbl!r}].weights[{wk!r}]")
            else:
                weights_dict = {}
            label_specs_list.append((lbl, bias_val, platt_a, platt_b, weights_dict))

        self._label_specs: Tuple[
            Tuple[str, float, float, float, Dict[str, float]], ...
        ] = tuple(label_specs_list)
        self._num_labels = len(self._label_specs)
        self._base_logits: Tuple[float, ...] = tuple(spec[1] for spec in self._label_specs)
        self._platt_params: Tuple[Tuple[float, float], ...] = tuple(
            (spec[2], spec[3]) for spec in self._label_specs
        )

        # Inverted sparse feature indexes for O(nnz) single-pass inference across all labels
        inv_map: Dict[str, List[Tuple[int, float]]] = {}
        for lbl_idx, (_, _, _, _, weights) in enumerate(self._label_specs):
            for fname, w_val in weights.items():
                inv_map.setdefault(fname, []).append((lbl_idx, w_val))

        self._feature_index: Dict[str, Tuple[Tuple[int, float], ...]] = {
            k: tuple(v) for k, v in inv_map.items()
        }
        self._unigram_index: Dict[str, Tuple[Tuple[int, float], ...]] = {}
        self._neg_unigram_index: Dict[str, Tuple[Tuple[int, float], ...]] = {}
        self._bigram_index: Dict[Tuple[str, str], Tuple[int, Tuple[Tuple[int, float], ...]]] = {}
        self._neg_bigram_index: Dict[Tuple[str, str], Tuple[int, Tuple[Tuple[int, float], ...]]] = {}

        bg_canon_id = 0
        nb_canon_id = 0
        for fname, postings in self._feature_index.items():
            if fname.startswith("neg:"):
                self._neg_unigram_index[fname[4:]] = postings
            elif fname.startswith("bg:"):
                body = fname[3:]
                if "_" in body:
                    bg_canon_id += 1
                    entry = (bg_canon_id, postings)
                    for sep_idx in (i for i, ch in enumerate(body) if ch == "_"):
                        self._bigram_index.setdefault((body[:sep_idx], body[sep_idx + 1 :]), entry)
            elif fname.startswith("neg_bg:"):
                body = fname[7:]
                if "_" in body:
                    nb_canon_id += 1
                    entry = (nb_canon_id, postings)
                    for sep_idx in (i for i, ch in enumerate(body) if ch == "_"):
                        self._neg_bigram_index.setdefault((body[:sep_idx], body[sep_idx + 1 :]), entry)
            elif not fname.startswith(("num:", "tag:")):
                self._unigram_index[fname] = postings

        self._unigram_keys: frozenset[str] = frozenset(self._unigram_index)
        self._bigram_keys: frozenset[Tuple[str, str]] = frozenset(self._bigram_index)
        self._bigram_first_tokens: frozenset[str] = frozenset(pair[0] for pair in self._bigram_keys)
        self._bigram_second_tokens: frozenset[str] = frozenset(pair[1] for pair in self._bigram_keys)
        raw_onnx_vocab = payload.get("onnx_vocab")
        if raw_onnx_vocab is not None:
            if not isinstance(raw_onnx_vocab, (list, tuple)) or not all(
                isinstance(f, str) and f for f in raw_onnx_vocab
            ):
                raise ValueError(f"Model '{self.model_id}' field 'onnx_vocab' must be a sequence of non-empty strings.")
            self._onnx_vocab: Tuple[str, ...] = tuple(raw_onnx_vocab)
        else:
            self._onnx_vocab = ()
        self._onnx_vocab_index: Dict[str, int] = {f: idx for idx, f in enumerate(self._onnx_vocab)}
        self._cache_lock = threading.RLock()
        self._prob_cache: Dict[str, Dict[str, float]] = {}
        self._sig_cache: Dict[Tuple[Any, ...], Tuple[Dict[str, float], Dict[str, List[Dict[str, Any]]]]] = {}
        self._vocab_sig_cache: Dict[Tuple[Any, ...], Dict[str, float]] = {}

    def _predict_onnx_probs(self, feats: Dict[str, float]) -> Optional[Dict[str, float]]:
        session = self.artifact.onnx_session
        if session is None or not self._onnx_vocab:
            return None
        vec = [0.0] * len(self._onnx_vocab)
        idx_map = self._onnx_vocab_index
        for k, v in feats.items():
            idx = idx_map.get(k)
            if idx is not None:
                vec[idx] = _require_finite_float(v, name=f"features[{k!r}]")
        input_name = session.get_inputs()[0].name
        outputs = session.run(None, {input_name: [vec]})
        if not outputs:
            return None
        row = outputs[0][0]
        if len(row) < len(self.labels):
            raise ValueError(
                f"ONNX session returned {len(row)} outputs for {len(self.labels)} labels."
            )
        out: Dict[str, float] = {}
        for i, lbl in enumerate(self.labels):
            val = _require_finite_float(row[i], name=f"onnx_output[{lbl!r}]")
            out[lbl] = round(min(max(val, 0.0), 1.0), 6)
        return out

    def predict_features(
        self,
        feats: Mapping[str, float],
        *,
        top_k: int = 5,
        include_attributions: bool = True,
    ) -> Tuple[Dict[str, float], Dict[str, List[Dict[str, Any]]]]:
        """Evaluate calibrated probabilities and top-K signed attributions from sparse features."""
        if isinstance(top_k, bool):
            raise ValueError(f"top_k must be an integer, got {top_k!r}.")
        clean_feats: Dict[str, float] = {
            str(fname): _require_finite_float(fval, name=f"features[{fname!r}]")
            for fname, fval in feats.items()
        }
        probs: Dict[str, float] = {}
        attributions: Dict[str, List[Dict[str, Any]]] = {}

        onnx_probs = self._predict_onnx_probs(clean_feats) if self.artifact.onnx_session is not None else None
        k_lim = max(1, int(top_k))

        for lbl, bias, platt_a, platt_b, weights in self._label_specs:
            logit_z = bias
            contribs: List[Tuple[float, str]] = []
            for fname, fval in clean_feats.items():
                w = weights.get(fname)
                if w is not None:
                    c = w * fval
                    logit_z += c
                    if include_attributions:
                        scaled_c = platt_a * c
                        if abs(scaled_c) > 1e-9:
                            contribs.append((scaled_c, fname))

            if not math.isfinite(logit_z):
                raise ValueError(f"Non-finite logit computed for label '{lbl}': {logit_z!r}.")

            if onnx_probs is not None and lbl in onnx_probs:
                probs[lbl] = onnx_probs[lbl]
            else:
                probs[lbl] = round(sigmoid(platt_a * logit_z + platt_b), 6)

            if include_attributions:
                top_items = heapq.nlargest(k_lim, contribs, key=lambda item: (abs(item[0]), item[1]))
                top_items.sort(key=lambda item: (-abs(item[0]), item[1]))
                attributions[lbl] = [
                    {
                        "feature": fname,
                        "contribution": round(float(val), 6),
                        "direction": "positive" if val >= 0.0 else "negative",
                    }
                    for val, fname in top_items
                ]
            else:
                attributions[lbl] = []

        return probs, attributions

    def predict_signature(
        self,
        signature_key: str,
        *,
        text: str = "",
        numeric_features: Optional[Mapping[str, float]] = None,
        structured_tokens: Sequence[str] = (),
        top_k: int = 5,
        include_attributions: bool = True,
    ) -> Tuple[Dict[str, float], Dict[str, List[Dict[str, Any]]]]:
        """Deduplicated signature evaluator with bounded thread-safe memoization."""
        if isinstance(top_k, bool):
            raise ValueError(f"top_k must be an integer, got {top_k!r}.")
        validated_numeric: Tuple[Tuple[str, float], ...] = ()
        if numeric_features:
            validated_numeric = tuple(
                sorted(
                    (str(key), _require_finite_float(val, name=f"numeric_features[{key!r}]"))
                    for key, val in numeric_features.items()
                )
            )
        raw_structured = tuple(structured_tokens) if structured_tokens else ()
        structured_key = tuple(str(t) for t in raw_structured)
        k_lim = max(1, int(top_k))
        inc_attr = bool(include_attributions)
        cache_key: Tuple[Any, ...] = (
            "sig",
            signature_key,
            text,
            validated_numeric,
            structured_key,
            k_lim,
            inc_attr,
        )
        with self._cache_lock:
            cached = self._sig_cache.get(cache_key)
            if cached is not None:
                cached_probs, cached_attrs = cached
                return (
                    dict(cached_probs),
                    {k: [dict(item) for item in items] for k, items in cached_attrs.items()},
                )

        if numeric_features or raw_structured:
            feats = extract_sparse_features(
                text,
                numeric_features=numeric_features,
                structured_tokens=raw_structured,
            )
        else:
            feats = extract_text_only_features_fast(text)

        probs, attrs = self.predict_features(
            feats,
            top_k=k_lim,
            include_attributions=inc_attr,
        )
        with self._cache_lock:
            if len(self._sig_cache) < 100_000:
                self._sig_cache[cache_key] = (probs, attrs)
            if (
                not numeric_features
                and not raw_structured
                and signature_key == text
                and len(self._prob_cache) < 100_000
            ):
                self._prob_cache.setdefault(signature_key, probs)
        return (
            dict(probs),
            {k: [dict(item) for item in items] for k, items in attrs.items()},
        )

    def score_signatures_batch(
        self,
        signatures: Iterable[str],
        *,
        top_k: int = 5,
        include_attributions: bool = False,
        numeric_features: Optional[Sequence[Optional[Mapping[str, float]]]] = None,
        structured_tokens: Optional[Sequence[Sequence[str]]] = None,
    ) -> List[Dict[str, float]]:
        """
        High-throughput batch signature scoring deduplicated by signature string
        and matched-vocabulary signature (<50ms for 10k distinct signatures).
        Supports optional per-signature `numeric_features` (`num:`) and `structured_tokens`
        (`tag:`), and delegates to `onnx_session` whenever loaded.
        """
        if isinstance(top_k, bool):
            raise ValueError(f"top_k must be an integer, got {top_k!r}.")
        k_lim = max(1, int(top_k))
        inc_attr = bool(include_attributions)

        if numeric_features is not None or structured_tokens is not None:
            sig_list = list(signatures)
            if numeric_features is not None and len(numeric_features) != len(sig_list):
                raise ValueError(
                    f"numeric_features length ({len(numeric_features)}) must match signatures length ({len(sig_list)})."
                )
            if structured_tokens is not None and len(structured_tokens) != len(sig_list):
                raise ValueError(
                    f"structured_tokens length ({len(structured_tokens)}) must match signatures length ({len(sig_list)})."
                )
            extra_results: List[Dict[str, float]] = []
            for idx_s, sig in enumerate(sig_list):
                nf = numeric_features[idx_s] if numeric_features is not None else None
                st = structured_tokens[idx_s] if structured_tokens is not None else ()
                feats = extract_sparse_features(
                    sig,
                    numeric_features=nf,
                    structured_tokens=st,
                )
                probs, _ = self.predict_features(
                    feats,
                    top_k=k_lim,
                    include_attributions=inc_attr,
                )
                extra_results.append(probs)
            return extra_results

        if self.artifact.onnx_session is not None:
            onnx_results: List[Dict[str, float]] = []
            with self._cache_lock:
                prob_cache = self._prob_cache
                sig_cache = self._sig_cache
                prob_rem = 100_000 - len(prob_cache)
                sig_rem = 100_000 - len(sig_cache)
                for sig in signatures:
                    if not inc_attr:
                        hit_p = prob_cache.get(sig)
                        if hit_p is not None:
                            onnx_results.append(dict(hit_p))
                            continue
                    else:
                        hit_s = sig_cache.get(("batch", sig, k_lim, True))
                        if hit_s is not None:
                            onnx_results.append(dict(hit_s[0]))
                            continue
                    feats = extract_text_only_features_fast(sig)
                    probs, attrs = self.predict_features(
                        feats,
                        top_k=k_lim,
                        include_attributions=inc_attr,
                    )
                    if inc_attr and sig_rem > 0:
                        sig_cache[("batch", sig, k_lim, True)] = (probs, attrs)
                        sig_rem -= 1
                    if prob_rem > 0 and sig not in prob_cache:
                        prob_cache[sig] = probs
                        prob_rem -= 1
                    onnx_results.append(dict(probs))
            return onnx_results
        with self._cache_lock:
            prob_cache = self._prob_cache
            prob_get = prob_cache.get
            sig_cache = self._sig_cache
            vocab_cache = self._vocab_sig_cache
            vocab_get = vocab_cache.get
            uni_keys = self._unigram_keys
            bi_keys = self._bigram_keys
            bi_first = self._bigram_first_tokens
            bi_second = self._bigram_second_tokens
            labels = self.labels
            n_lbl = self._num_labels
            base_logits = self._base_logits
            platt_params = self._platt_params
            uni_get = self._unigram_index.get
            neg_uni_get = self._neg_unigram_index.get
            bi_get = self._bigram_index.get
            neg_bi_get = self._neg_bigram_index.get
            neg_disjoint = _NEGATION_CUES.isdisjoint
            neg_cues = _NEGATION_CUES
            clause_split = _NEGATION_BOUNDARY_RE.split
            m_exp = math.exp
            results: List[Dict[str, float]] = []
            append_res = results.append
            copy_dict = dict
            tok_findall = _TOKEN_RE.findall
            specs = self._label_specs
            prob_rem = 100_000 - len(prob_cache)
            sig_rem = 100_000 - len(sig_cache)

            for sig in signatures:
                hit_p = prob_get(sig)
                if hit_p is not None and not inc_attr:
                    append_res(copy_dict(hit_p))
                    continue

                low = sig.lower()
                probs: Optional[Dict[str, float]]
                if "\n" not in low and "." not in low and ";" not in low and "!" not in low and "?" not in low:
                    raw_tokens = tok_findall(low)
                    if neg_disjoint(raw_tokens):
                        u_hit = tuple(sorted({t for t in raw_tokens if t in uni_keys}))
                        n_toks = len(raw_tokens)
                        if n_toks >= 2 and bi_first:
                            b_ids: List[int] = []
                            b_postings: List[Tuple[Tuple[int, float], ...]] = []
                            seen_bid: set[int] = set()
                            for idx_t in range(n_toks - 1):
                                t0 = raw_tokens[idx_t]
                                if t0 in bi_first:
                                    t1 = raw_tokens[idx_t + 1]
                                    if t1 in bi_second:
                                        entry = bi_get((t0, t1))
                                        if entry is not None and entry[0] not in seen_bid:
                                            seen_bid.add(entry[0])
                                            b_ids.append(entry[0])
                                            b_postings.append(entry[1])
                            if b_ids:
                                b_ids.sort()
                                b_hit_ids: Tuple[int, ...] = tuple(b_ids)
                            else:
                                b_hit_ids = ()
                        else:
                            b_postings = []
                            b_hit_ids = ()
                        v_key: Tuple[Any, ...] = (u_hit, b_hit_ids)
                        probs = vocab_get(v_key)
                        if probs is None:
                            logits = list(base_logits)
                            for tok in u_hit:
                                for idx, w in uni_get(tok, ()):
                                    logits[idx] += w
                            for postings in b_postings:
                                for idx, w in postings:
                                    logits[idx] += w
                            probs_d: Dict[str, float] = {}
                            for i in range(n_lbl):
                                pa, pb = platt_params[i]
                                z = pa * logits[i] + pb
                                if z >= 35.0:
                                    p_val = 1.0
                                elif z <= -35.0:
                                    p_val = 0.0
                                elif z >= 0.0:
                                    p_val = 1.0 / (1.0 + m_exp(-z))
                                else:
                                    ez = m_exp(z)
                                    p_val = ez / (1.0 + ez)
                                probs_d[labels[i]] = round(p_val, 6)
                            probs = probs_d
                            if len(vocab_cache) < 100_000:
                                vocab_cache[v_key] = probs
                    else:
                        probs = None
                else:
                    probs = None

                if probs is None:
                    logits = list(base_logits)
                    seen: set[Any] = set()
                    for clause in clause_split(low):
                        c_tokens = tok_findall(clause)
                        if not c_tokens:
                            continue
                        neg_rem = 0
                        prev_tok: Optional[str] = None
                        prev_neg = False
                        for tok in c_tokens:
                            if tok in neg_cues:
                                neg_rem = _NEGATION_WINDOW
                                if tok not in seen:
                                    seen.add(tok)
                                    postings = uni_get(tok)
                                    if postings is not None:
                                        for idx, w in postings:
                                            logits[idx] += w
                                prev_tok = tok
                                prev_neg = True
                                continue

                            if neg_rem > 0:
                                neg_rem -= 1
                                is_neg = True
                                n_key = ("n", tok)
                                if n_key not in seen:
                                    seen.add(n_key)
                                    postings = neg_uni_get(tok)
                                    if postings is not None:
                                        for idx, w in postings:
                                            logits[idx] += w
                            else:
                                is_neg = False
                                if tok not in seen:
                                    seen.add(tok)
                                    postings = uni_get(tok)
                                    if postings is not None:
                                        for idx, w in postings:
                                            logits[idx] += w

                            if prev_tok is not None:
                                if is_neg or prev_neg:
                                    nb_entry = neg_bi_get((prev_tok, tok))
                                    if nb_entry is not None:
                                        nb_key = ("nb", nb_entry[0])
                                        if nb_key not in seen:
                                            seen.add(nb_key)
                                            for idx, w in nb_entry[1]:
                                                logits[idx] += w
                                else:
                                    b_entry = bi_get((prev_tok, tok))
                                    if b_entry is not None:
                                        b_key = ("b", b_entry[0])
                                        if b_key not in seen:
                                            seen.add(b_key)
                                            for idx, w in b_entry[1]:
                                                logits[idx] += w
                            prev_tok = tok
                            prev_neg = is_neg

                    probs_d = {}
                    for i in range(n_lbl):
                        pa, pb = platt_params[i]
                        z = pa * logits[i] + pb
                        if z >= 35.0:
                            p_val = 1.0
                        elif z <= -35.0:
                            p_val = 0.0
                        elif z >= 0.0:
                            p_val = 1.0 / (1.0 + m_exp(-z))
                        else:
                            ez = m_exp(z)
                            p_val = ez / (1.0 + ez)
                        probs_d[labels[i]] = round(p_val, 6)
                    probs = probs_d

                if inc_attr:
                    s_key: Tuple[Any, ...] = ("batch", sig, k_lim, True)
                    if s_key not in sig_cache:
                        attrs: Dict[str, List[Dict[str, Any]]] = {}
                        feats = extract_text_only_features_fast(sig)
                        for lbl, _, platt_a, _, weights in specs:
                            contribs = [
                                (platt_a * weights[fname] * fval, fname)
                                for fname, fval in feats.items()
                                if fname in weights and abs(platt_a * weights[fname] * fval) > 1e-9
                            ]
                            top_items = heapq.nlargest(k_lim, contribs, key=lambda item: (abs(item[0]), item[1]))
                            top_items.sort(key=lambda item: (-abs(item[0]), item[1]))
                            attrs[lbl] = [
                                {
                                    "feature": fname,
                                    "contribution": round(float(val), 6),
                                    "direction": "positive" if val >= 0.0 else "negative",
                                }
                                for val, fname in top_items
                            ]
                        if sig_rem > 0:
                            sig_cache[s_key] = (probs, attrs)
                            sig_rem -= 1
                if prob_rem > 0 and sig not in prob_cache:
                    prob_cache[sig] = probs
                    prob_rem -= 1

                append_res(copy_dict(probs))

            return results


def _train_binary_l2_logistic_pure(
    feature_dicts: Sequence[Dict[str, float]],
    y_true: Sequence[int],
    *,
    l2_reg: float = 0.01,
    max_iter: int = 250,
    max_features: int = 1200,
) -> Tuple[float, Dict[str, float]]:
    """
    Deterministic pure-Python L2-regularized logistic regression trainer using
    Nesterov accelerated gradient descent on sparse feature vectors.
    """
    n = len(feature_dicts)
    if n == 0 or n != len(y_true):
        raise ValueError("feature_dicts and y_true must be non-empty sequences of equal length.")
    l2_reg = _require_finite_float(l2_reg, name="l2_reg")
    if l2_reg < 0.0:
        raise ValueError(f"l2_reg must be >= 0.0, got {l2_reg!r}.")
    max_iter = _require_positive_int(max_iter, name="max_iter")
    max_features = _require_positive_int(max_features, name="max_features")

    ys = [float(_coerce_binary_label(y, label_name="y_true")) for y in y_true]
    df_counts: Dict[str, int] = {}
    for fd in feature_dicts:
        for fname, fval in fd.items():
            _require_finite_float(fval, name=f"feature[{fname!r}]")
            df_counts[fname] = df_counts.get(fname, 0) + 1

    # Keep deterministic sorted vocabulary bounded by max_features
    ranked_vocab = sorted(df_counts.items(), key=lambda item: (-item[1], item[0]))[:max_features]
    vocab = [fname for fname, _ in ranked_vocab]
    vocab_idx = {fname: idx for idx, fname in enumerate(vocab)}
    d = len(vocab)

    indexed_rows: List[Tuple[List[Tuple[int, float]], float]] = []
    for fd, y_val in zip(feature_dicts, ys):
        pairs = [(vocab_idx[k], _require_finite_float(v, name=f"feature[{k!r}]")) for k, v in fd.items() if k in vocab_idx]
        indexed_rows.append((pairs, y_val))

    w = [0.0] * d
    y_w = [0.0] * d
    pos_rate = sum(ys) / float(n)
    clipped_rate = min(max(pos_rate, 1e-4), 1.0 - 1e-4)
    b = math.log(clipped_rate / (1.0 - clipped_rate))
    y_b = b

    # Estimate Lipschitz constant L <= 0.25 * max ||x_i||^2 / N + l2_reg
    max_sq_norm = max((sum(v * v for _, v in pairs) for pairs, _ in indexed_rows), default=1.0)
    lip = max(0.25 * max_sq_norm + l2_reg, 1e-3)
    lr = 1.0 / lip
    t_nesterov = 1.0
    inv_n = 1.0 / float(n)

    for _ in range(max_iter):
        grad_w = [l2_reg * val for val in y_w]
        grad_b = 0.0
        for pairs, y_val in indexed_rows:
            z = y_b
            for idx, fval in pairs:
                z += y_w[idx] * fval
            p = sigmoid(z)
            err = (p - y_val) * inv_n
            grad_b += err
            for idx, fval in pairs:
                grad_w[idx] += err * fval

        next_w = [y_w[i] - lr * grad_w[i] for i in range(d)]
        next_b = y_b - lr * grad_b

        next_t = 0.5 * (1.0 + math.sqrt(1.0 + 4.0 * t_nesterov * t_nesterov))
        beta = (t_nesterov - 1.0) / next_t

        max_step = abs(next_b - b)
        for i in range(d):
            diff = next_w[i] - w[i]
            if abs(diff) > max_step:
                max_step = abs(diff)
            y_w[i] = next_w[i] + beta * diff
        y_b = next_b + beta * (next_b - b)
        w = next_w
        b = next_b
        t_nesterov = next_t

        if max_step < 1e-6:
            break

    weights = {
        vocab[i]: round(float(w[i]), 6)
        for i in range(d)
        if abs(w[i]) >= 1e-4
    }
    return round(float(b), 6), weights


def _train_binary_l2_logistic_sklearn(
    feature_dicts: Sequence[Dict[str, float]],
    y_true: Sequence[int],
    *,
    l2_reg: float = 0.01,
    max_iter: int = 1000,
    max_features: int = 1200,
) -> Tuple[float, Dict[str, float]]:
    from sklearn.feature_extraction import DictVectorizer
    from sklearn.linear_model import LogisticRegression

    l2_reg = _require_finite_float(l2_reg, name="l2_reg")
    if l2_reg < 0.0:
        raise ValueError(f"l2_reg must be >= 0.0, got {l2_reg!r}.")
    max_iter = _require_positive_int(max_iter, name="max_iter")
    max_features = _require_positive_int(max_features, name="max_features")

    df_counts: Dict[str, int] = {}
    for fd in feature_dicts:
        for fname, fval in fd.items():
            _require_finite_float(fval, name=f"feature[{fname!r}]")
            df_counts[fname] = df_counts.get(fname, 0) + 1
    keep = {fname for fname, _ in sorted(df_counts.items(), key=lambda item: (-item[1], item[0]))[:max_features]}
    filtered = [
        {k: _require_finite_float(v, name=f"feature[{k!r}]") for k, v in fd.items() if k in keep}
        for fd in feature_dicts
    ]

    vec = DictVectorizer(sparse=True)
    x_mat = vec.fit_transform(filtered)
    ys = [_coerce_binary_label(y, label_name="y_true") for y in y_true]
    c_val = 1.0 / max(l2_reg * float(len(ys)), 1e-6)
    clf = LogisticRegression(C=c_val, max_iter=max_iter, solver="lbfgs", random_state=42)
    clf.fit(x_mat, ys)
    names = vec.get_feature_names_out()
    coef = clf.coef_[0]
    weights = {
        str(names[i]): round(float(coef[i]), 6)
        for i in range(len(names))
        if abs(float(coef[i])) >= 1e-4
    }
    bias = round(float(clf.intercept_[0]), 6)
    return bias, weights


def train_sparse_multilabel_model(
    records: Sequence[Mapping[str, Any]],
    *,
    model_id: str,
    task: str,
    labels: Sequence[str],
    version: str = "1.0",
    l2_reg: float = 0.005,
    max_iter: int = 300,
    max_features_per_label: int = 1200,
    backend: str = "auto",
    calibration_split: float = 0.2,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Train a deterministic calibrated multi-label / binary sparse L2-logistic + Platt artifact.
    Supports both pure-Python training and optional `scikit-learn` backend.
    """
    norm_backend = str(backend or "auto").strip().lower()
    if norm_backend not in {"auto", "pure_python", "sklearn"}:
        raise ValueError(f"Unsupported training backend '{backend}'.")

    l2_reg = _require_finite_float(l2_reg, name="l2_reg")
    if l2_reg < 0.0:
        raise ValueError(f"l2_reg must be >= 0.0, got {l2_reg!r}.")
    max_iter = _require_positive_int(max_iter, name="max_iter")
    max_features_per_label = _require_positive_int(max_features_per_label, name="max_features_per_label")
    calibration_split = _require_finite_float(calibration_split, name="calibration_split")
    if calibration_split <= 0.0 or calibration_split >= 1.0:
        raise ValueError(f"calibration_split must be in (0.0, 1.0), got {calibration_split!r}.")

    use_sklearn = False
    if norm_backend in {"auto", "sklearn"}:
        try:
            import sklearn.linear_model as _sklearn_lm

            use_sklearn = hasattr(_sklearn_lm, "LogisticRegression")
        except ImportError:
            if norm_backend == "sklearn":
                raise RuntimeError("scikit-learn is required when backend='sklearn'.")
            use_sklearn = False

    n = len(records)
    if n < 4:
        raise ValueError("At least 4 labeled records are required to train and calibrate a model.")

    feats_all: List[Dict[str, float]] = []
    for rec in records:
        if "features" in rec and isinstance(rec["features"], Mapping):
            feats_all.append(
                {
                    str(k): _require_finite_float(v, name=f"record.features[{k!r}]")
                    for k, v in rec["features"].items()
                }
            )
        else:
            feats_all.append(
                extract_sparse_features(
                    str(rec.get("text") or ""),
                    numeric_features=rec.get("numeric_features")
                    if isinstance(rec.get("numeric_features"), Mapping)
                    else None,
                    structured_tokens=tuple(rec.get("structured_tokens") or ()),
                )
            )

    split_idx = max(2, min(n - 2, int(round(n * (1.0 - calibration_split)))))
    train_feats = feats_all[:split_idx]
    cal_feats = feats_all[split_idx:]
    train_recs = records[:split_idx]
    cal_recs = records[split_idx:]

    models_table: Dict[str, Any] = {}
    metrics_by_label: Dict[str, Any] = {}

    for lbl in labels:
        y_train: List[int] = []
        for rec in train_recs:
            raw_lbls = rec.get("labels")
            if raw_lbls is not None and not isinstance(raw_lbls, Mapping):
                raise ValueError(f"Record 'labels' must be a mapping, got {type(raw_lbls).__name__}.")
            raw_y = raw_lbls.get(lbl, False) if isinstance(raw_lbls, Mapping) else False
            y_train.append(_coerce_binary_label(raw_y, label_name=str(lbl)))
        y_cal: List[int] = []
        for rec in cal_recs:
            raw_lbls = rec.get("labels")
            if raw_lbls is not None and not isinstance(raw_lbls, Mapping):
                raise ValueError(f"Record 'labels' must be a mapping, got {type(raw_lbls).__name__}.")
            raw_y = raw_lbls.get(lbl, False) if isinstance(raw_lbls, Mapping) else False
            y_cal.append(_coerce_binary_label(raw_y, label_name=str(lbl)))

        if len(set(y_train)) < 2:
            bias = 0.0
            weights: Dict[str, float] = {}
        elif use_sklearn:
            bias, weights = _train_binary_l2_logistic_sklearn(
                train_feats,
                y_train,
                l2_reg=l2_reg,
                max_iter=max(300, max_iter),
                max_features=max_features_per_label,
            )
        else:
            bias, weights = _train_binary_l2_logistic_pure(
                train_feats,
                y_train,
                l2_reg=l2_reg,
                max_iter=max_iter,
                max_features=max_features_per_label,
            )

        cal_logits: List[float] = []
        for fd in cal_feats:
            z = bias
            for k, v in fd.items():
                w_val = weights.get(k)
                if w_val is not None:
                    z += w_val * v
            cal_logits.append(z)

        platt_a, platt_b = fit_platt_scaler(cal_logits, y_cal, from_probs=False)
        cal_probs = [sigmoid(platt_a * z + platt_b) for z in cal_logits]
        lbl_metrics = evaluate_calibration(y_cal, cal_probs)

        models_table[str(lbl)] = {
            "bias": bias,
            "platt": {"a": platt_a, "b": platt_b},
            "weights": weights,
        }
        metrics_by_label[str(lbl)] = lbl_metrics

    artifact_payload: Dict[str, Any] = {
        "schema_version": 1,
        "model_id": model_id,
        "version": version,
        "task": task,
        "labels": [str(lbl) for lbl in labels],
        "vectorizer": {
            "kind": "sparse_unigram_bigram_negwindow_numeric_v1",
            "negation_window": _NEGATION_WINDOW,
        },
        "models": models_table,
    }
    train_summary = {
        "model_id": model_id,
        "task": task,
        "backend": "sklearn" if use_sklearn else "pure_python",
        "train_samples": len(train_recs),
        "calibration_samples": len(cal_recs),
        "metrics_by_label": metrics_by_label,
    }
    return artifact_payload, train_summary
