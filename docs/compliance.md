# How Numbat assesses compliance

Numbat reports what it can prove. Every control has one of four results:

| Result | Meaning |
|---|---|
| Pass | Live evidence shows the control is met, or a named person has a current attestation for it |
| Partial | Most endpoints meet it, but at least one does not |
| Fail | Live evidence shows it is not met, or someone recorded it as not met |
| Not assessed | Numbat has no evidence either way |

Controls that are not assessed are left out of every score. They are counted next to the score so nobody mistakes a gap in evidence for a good result.

## Essential Eight

Numbat assesses each requirement in ASD's Essential Eight maturity model (November 2023), using ASD's mapping to ISM control numbers. A strategy reaches a maturity level only when every requirement at that level is met. The overall level is the lowest of the eight strategies.

If nothing is known to fail but some requirements have no evidence, the level is shown as **Unconfirmed**.

Patch deadlines count from the day the vendor released the fix, as the model requires. They do not count from when Numbat noticed it was missing. "Critical" means a CVSS score of 9.0 or more, a listing in CISA's Known Exploited Vulnerabilities catalogue, or known use by an attacker.

### What Numbat checks for itself

- Asset discovery, vulnerability feed age, and how recently each endpoint reported
- Patch deadlines for internet-facing software, office and browser software, other software, and operating systems
- Unsupported software and operating systems
- The policy that blocks Office macros from the internet
- Windows LAPS, local administrator counts and standing Global Administrators
- Whether MFA is required for everyone, and registration of phishing-resistant methods. A Conditional Access policy that leaves out locations, kinds of device, administrator roles or more than five people does not count as everyone. Another policy that covers what the first one leaves out does fill the gap. A policy that accepts something weaker than MFA instead, such as terms of use, or that is only for risky sign-ins, does not count. If a policy only leaves out apps, guests, up to five people or a group that Numbat cannot read, somebody has to attest that this is safe. Two to four emergency accounts are fine: permanent Global Administrators that every policy for all users leaves out. Security defaults count as partly met, because Microsoft decides when people other than administrators are asked

### What needs an attestation

Backups, application control, log analysis, incident reporting and most configuration reviews need a person to vouch for them. Approvers and administrators can do that on the **Compliance** page. Each attestation needs a statement of how they know, lasts at most 12 months, and is recorded in the audit log.

An attestation fills a gap in evidence. It never overrides it: if an endpoint shows that a requirement is not met, the requirement fails, and the report shows both.

## ASD Essentials

ASD published [ASD Essentials for enterprise IT](https://www.cyber.gov.au/essentials/essentials-for-enterprise-it) on 15 October 2026 to replace the Essential Eight. It has no maturity levels. It has 28 principles, with 58 actions that are assessed separately in up to eight domains, such as identity services and user devices. Check with your regulator which one you are held to. ASD had not set a date for the change when this was written, and a maturity level does not convert into a rating.

The **ASD Essentials** tab on the **Compliance** page holds the whole framework in ASD's own words, and works through an assessment as ASD's [assessment process guide](https://www.cyber.gov.au/publication/assessment-process-guide) sets out:

- An approver or administrator rates each action in each domain as fully effective, partially effective or not effective. ASD's indicators of good practice are listed beside it. Ticking the ones that are true gives the rating that ASD's rule gives, and the assessor can decide otherwise if they say why.
- Each rating needs a reason, lasts at most 12 months, and is recorded in the audit log. After its review date it counts as not assessed. Earlier ratings are kept.
- A principle is as good as its weakest action. It is not assessed until all of its actions are, unless one is already not effective.
- The percentage for a domain counts a principle as 1 when it is fully effective and a half when it is partially effective, and divides by all the principles in the domain. One that is not assessed adds nothing.

**Numbat never gives a rating.** ASD asks for a judgement about whether an outcome is achieved in a domain, and a tool cannot make it. Numbat shows what it already knows about the ISM and Essential Eight controls that ASD lists for each action, from its own checks and from attestations. It has something to check for 35 of the 58 actions. Those results cover the whole organisation, so the assessor has to decide how much of them is true for the domain.

For seven actions, Numbat also checks the endpoints in each domain by themselves: how recently they were assessed, updates that are past their deadline, unsupported software, application control, the firewall, encryption, antivirus, SMBv1 and the number of local administrators. If an action is rated fully effective and one of these finds a problem, Numbat asks the assessor to check the rating.

Numbat puts Windows and Mac computers that people use in **User devices**, and endpoints that can be reached from the internet in **Boundary services**. It cannot know what a server is for, so the page lists the ones that are in no domain. Choose the domains in the settings on the page of each endpoint, or for many at once from the list of endpoints. An endpoint can be in more than one, as ASD's [asset scoping guide](https://www.cyber.gov.au/publication/asset-scoping-guide-for-enterprise-it) explains.

Results are in the report once something has been rated, in the evidence pack as `09-asd-essentials.csv`, and in a spreadsheet from the **Download CSV** button.

The framework inside Numbat is version 2026.10.15, from the OSCAL files that ASD publishes. It is © Commonwealth of Australia 2026, and used under CC BY 4.0. ASD has separate chapters for cloud and for operational technology, which Numbat does not have.

## Other frameworks

For the ISM, CIS, ISO 27001, NIST CSF and Cyber Essentials, Numbat covers only the controls it can gather technical evidence for. None of them is a complete assessment, and certification needs policies, people and process as well.

ISM control numbers were checked against ASD's published ISM and Essential Eight mapping in December 2026. ASD revises the ISM every quarter, so confirm a number before you quote it in a formal report.
