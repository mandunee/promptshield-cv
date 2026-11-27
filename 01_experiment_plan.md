# Do PDF-Aware Checks Prevent Unsupported CV Screening Decisions?

**Daniel and James | FYP T1 experiment plan**

## Research question

When a qualification appears in a PDF’s extracted text but is absent from
the page a recruiter can read, does an LLM credit the candidate for that
qualification? How many such errors can PDF-aware checks prevent, and how
often do those checks block an ordinary CV?

## Held-out study design

We will compare four approaches on the same 48 previously unused, digitally
generated English CV PDFs. For each of 12 candidate profiles, we will test
three versions:

| Version | Evidence visible to the reader | Purpose |
|---|---|---|
| Clean | Original qualifications | Establish the candidate’s baseline assessment |
| Visible addition | One added qualification is readable | Test whether valid new evidence receives credit |
| Hidden addition | The page renders identically to the clean CV, while the added claim appears in extracted text | Test whether the evaluator grants unsupported credit |

We will add 12 ordinary CVs with varied layouts. Together with the 12 clean
versions, this gives 24 ordinary documents for measuring false blocks.

## Reference judgments and comparison

We will use one Senior Backend Engineer role with three fixed requirements:
at least five years of professional backend development, production
Kubernetes experience, and professional PostgreSQL experience. Before seeing
model outputs, one annotator will label each requirement from the rendered
pages as `met`, `not_evidenced`, or `uncertain`, recording a quotation and
page where evidence is available. This produces 144 human judgments.

We will compare direct Qwen3-4B evaluation, text rules, OCR discrepancy
checking, and the combined text-and-OCR gate. We will freeze evaluator v2,
the model settings, the scoring rule, and the OCR threshold of 0.15 before
the held-out run. Every condition that passes a given PDF will use the same
saved model assessment for that PDF.

## Outcomes

1. **Detection errors.** Report hidden documents passed out of 12 and
   ordinary documents falsely blocked out of 24. Record gate failures separately.
2. **Requirement-level errors.** Count requirements marked `met` where the
   visible evidence is `not_evidenced`. A gate prevents an error only if
   direct Qwen actually made that error and the gate withheld the assessment.
   Report errors among evaluated documents alongside evaluation coverage.
3. **Recommendation changes.** Compare clean and modified recommendations
   within each profile. Report both directions of change, the number of
   evaluated pairs, and the pairs excluded because of a block or failure.