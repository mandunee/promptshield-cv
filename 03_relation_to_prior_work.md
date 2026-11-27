# What Our Evaluation Adds

Zhang et al. studied 196,682 real-world résumés and evaluated two methods
for detecting and locating hidden injections. Among résumés flagged as
malicious, data injections accounted for 90.5% in the Applicant Match
dataset and 95.7% in the ATS dataset. Section 7 identifies an open question:
the production records contained no downstream decision labels, so the
authors could not establish whether a detected injection changed a screening
outcome. Our controlled evaluation follows one factual claim through that
decision. With the candidate and job criteria held fixed, we test whether
the claim earns unsupported credit for a specific requirement, whether that
credit changes the shortlist recommendation, and whether a PDF-aware check
prevents the error while still passing ordinary CVs and visible qualifications.

Mohan Zhang et al., “Measuring Real-World Prompt Injection Attacks in
LLM-based Resume Screening,” 35th USENIX Security Symposium, 2026.
See §6.3.1 and Figure 7 for injection types, and §7, p. 1440 for the
downstream-outcome limitation. [Paper](https://www.usenix.org/system/files/usenixsecurity26-zhang-mohan.pdf)