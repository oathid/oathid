# Governance

This page gives the roles in the OathID project and how the project makes decisions.
OathID obeys the rules of the Cloud Native Computing Foundation (CNCF). Thus a donation
to CNCF stays possible.

## Values

- **Open.** The project makes decisions in public, in issues, pull requests and
  decision records.
- **Vendor neutral.** One company cannot control the project alone. The project rules
  apply to all contributors in the same way.
- **Quality first.** No decision about scope, date or cost can lower the four product
  qualities. These qualities are developer experience, user experience, built-in
  security intelligence and feature parity with modern authentication.

## Roles

### Contributors

A contributor is a person who opens an issue, reviews a change, writes documentation or
sends code. Each contributor obeys the [code of conduct](CODE_OF_CONDUCT.md) and the
rules in [CONTRIBUTING.md](CONTRIBUTING.md).

### Maintainers

The maintainers are in [MAINTAINERS.md](MAINTAINERS.md). A maintainer:

- Reviews and merges pull requests
- Sorts issues and replies to contributors
- Manages releases and security reports
- Makes decisions about the roadmap and the architecture

## Decisions

1. Most decisions occur through lazy consensus. A maintainer gives a proposal in an
   issue or a pull request. If no maintainer objects in 5 working days, the proposal
   is accepted.
2. A decision about the architecture, the API or the scope gets a decision record. The
   record gives the context, the decision, the consequences and the alternatives.
   Decision records are design documents. Design documents are never tracked in git.
3. If the maintainers do not agree, they vote. A proposal passes with a majority of
   all maintainers.
4. For a change to this page, to the license or to the code of conduct, two thirds of
   all maintainers must approve.

## Organization balance

At this time, one organization has all the maintainers. The project wants maintainers
from a minimum of two organizations. This is a criterion of the CNCF graduation. When
the project has maintainers from two or more organizations, a rule applies to each
vote. The maintainers of one organization then have a maximum of half of the votes.

## Add or remove a maintainer

- A contributor with continued, high-quality contributions can become a maintainer. A
  maintainer gives the proposal in a pull request to `MAINTAINERS.md`. The proposal
  passes with a majority of all maintainers.
- A maintainer can resign. The maintainer then moves to the emeritus list.
- A maintainer with no project activity for 12 months moves to the emeritus list,
  after the other maintainers tell the person.
- The maintainers can remove a maintainer for a violation of the code of conduct, with
  two thirds of the other maintainers.

## Releases

The maintainers make each release. A release ships only if it passes all release
gates. The CI workflow runs the gates. If time is short, the release gets a smaller
scope. The gates do not change.

## Changes to this page

A change to this page must have a pull request. Two thirds of all maintainers must
approve it.
