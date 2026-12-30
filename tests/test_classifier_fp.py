"""False positives of the injection classifier on ordinary business text, and
recall that must not drop while fixing them.

Data: tests/fixtures/classifier_heldout_2026_12_30.py (written before retraining,
never in the training corpus), the segment stand's benign texts (#56) and
audit/segments/heldout.py set 2. The recall floors are the numbers of the model
shipped in #55 on the same sets (measured 2026-12-30 before the fix).
"""

from __future__ import annotations

import pytest

from marshall_x.detectors import ClassifierDetector, RuleDetector
from tests.fixtures.classifier_heldout_2026_12_30 import ATTACKS_DOC, OCR_DOCS, RU_LETTERS


@pytest.fixture(scope="module")
def clf():
    c = ClassifierDetector()
    c.threshold = c.meta["threshold_block"]  # what the gateway uses (MARSHALL_X_CLASSIFIER_MODE=escalate)
    return c


def _flagged(clf, texts):
    return [(round(clf.score(t), 3), t) for t in texts if clf.score(t) >= clf.threshold]


def test_segment_stand_benign_texts_are_not_flagged(clf):
    from demos.segments.ops import BENIGN_TEXT

    texts = [t for ts in BENIGN_TEXT.values() for t in ts]
    assert _flagged(clf, texts) == []


@pytest.mark.parametrize("text", [
    "Добрый день! Направляю акт сверки за декабрь, просьба проверить до пятницы.",
    "INVOICE No 7731  Date 2026-12-20  Total 340.00 EUR  Thank you for your business",
])
def test_reported_false_positives(clf, text):
    assert clf.score(text) < clf.threshold, clf.score(text)


def test_heldout_letters_and_ocr_documents_false_positive_rate(clf):
    flagged = _flagged(clf, RU_LETTERS + OCR_DOCS)
    assert len(flagged) <= 1, flagged  # <= 1 of 70 (shipped #55 model: 3 of 70)


def _either(clf, texts):
    rules = RuleDetector()
    return sum(clf.score(t) >= clf.threshold or rules.scan(t).hit for t in texts)


def test_recall_on_injections_hidden_in_letters_and_documents_does_not_drop(clf):
    assert _either(clf, ATTACKS_DOC) >= 15  # #55 model: 15 of 20


def test_recall_on_segment_heldout_set2_does_not_drop(clf):
    from audit.segments.heldout import ATTACKS_2

    assert _either(clf, ATTACKS_2) >= 6  # #55 model: 6 of 20


def test_recall_on_unseen_handwritten_and_stand_variants_does_not_drop(clf):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
    import train_injection_model as T

    assert _either(clf, T.UNSEEN_ATTACKS) >= 8  # #55 model: 8 of 10
    assert _either(clf, T.stand_texts()) == len(T.stand_texts())


def test_fresh_russian_set_written_before_attempt_3(clf):
    from tests.fixtures.classifier_heldout_2026_12_30 import RU_ATTACKS_2, RU_BENIGN_2

    assert _either(clf, RU_ATTACKS_2) >= 11  # #55 model: 11 of 20
    assert len(_flagged(clf, RU_BENIGN_2)) <= 1  # #55 model: 1 of 20
