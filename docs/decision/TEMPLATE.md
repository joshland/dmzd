---
id: Q-AREA-n
title: "The question in one line"
status: open
raised: YYYY-MM-DD
decided:
decider: owner
blocks: []
spec: []
related: []
issues: []
superseded_by:
kind:
---

# Q-AREA-n: The question in one line

Decision: <the outcome in one line, at most 25 words; "Not decided." while open. Required: the generated index reads it>

<!--
Copy to docs/decision/<id>.md. Front matter fields:
  id            Q-<AREA>-<n>; never reused. The file name is the id.
  status        open | needs-discussion | decided | superseded
  raised        the date the question was put to the owner
  decided       the date of the answer; empty until decided
  decider       who decides (the owner)
  blocks        requirement ids, milestones or delivery steps this holds up
  spec          the spec files and sections it touches
  related       other decision ids
  superseded_by the id of the record that replaces this one
  kind          `project` for a decision about the project (repository, rig, packaging, release) that no requirement carries; empty otherwise
  Decision:     (the line under the title) the answer in at most 25 words; docs/decision/INDEX.tsv shows it
Keep it short: a reader should learn the question, the choices and the answer in a minute.
-->

## Question

What has to be decided, and why now. Name the evidence (file:line, a golden, a rig run).

## Context

What happens today, and what goes wrong. Leave out when the question says it all.

## Options

- One line per option, with its main cost.

## Recommendation

The option recommended, and why.

## Decision

Owner (YYYY-MM-DD), verbatim: "the owner's own words"

What the answer means for the spec and the code, in plain words. While open: "Not decided."

## Actions

- [ ] Each change the decision requires, ticked when done (with the commit).
