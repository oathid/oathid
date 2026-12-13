# step_mismatch

| Item | Value |
|---|---|
| HTTP status | 409 |
| Title | The step is not the current step of the flow. |
| Type | `https://docs.oathid.dev/errors/step_mismatch` |

## Meaning

The `step` value of the submit is not the name of the current step. The flow continued in a different tab or request.

## Causes

- Two tabs use the same flow.
- The UI shows a step that is not current.

## What to do

- Read the flow again, and show its current step.
