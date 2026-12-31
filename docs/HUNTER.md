# Model-driven hunting

**English** | [繁體中文](HUNTER.zh-TW.md)

`mission hunt` lets a language model explore an authorised target, and then has a second, separate conversation test every claim the first one made. The model chooses what to look at. It does not choose what is allowed: each request it proposes goes through the same scope, policy, approval, budget and evidence steps as any other action in this project.

> [!IMPORTANT]
> Responses from the target are sent to the model provider. Taiwan national ID numbers and payment card numbers that pass their checksum are masked first; other personal data is not. Check that your agreement with the target's owner allows this.

## Run it

You need a mission in the `running` state ([Running missions](AUTONOMOUS_MISSIONS.md)) and a sign-in or API key that the Anthropic SDK can find. The key is never read, logged or stored by this project.

```bash
python -m pip install --editable ".[ai]"
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
vuln-proof-claw mission hunt MISSION_ID --entry https://app.example.com/ --max-cost-usd 5
```

| Option | Purpose | Default |
| --- | --- | --- |
| `--entry` | URL where the hunt starts | required |
| `--preset` | Approval preset for exploit-shaped and `POST` requests | none: they are refused |
| `--identities` | File of test accounts to log in with | none: every request is anonymous |
| `--model` | Model that hunts | `claude-opus-5-6` |
| `--verifier-model` | Model that tests claims | same as `--model` |
| `--max-cost-usd` | Spending limit for the whole hunt | `5.0` |
| `--max-turns` | Turns before the hunt is stopped | `80` |
| `--no-fallback` | Do not let the provider answer with another model when the chosen one declines | fallback on |
| `--insecure-tls` | Do not verify the target's certificate | off |
| `--json` | Print the `hunt-v1` report | off |

The default model requires 30-day data retention at the provider. An organisation with zero data retention needs `--model claude-opus-5-5`.

## What the model can send

`GET`, `HEAD` and `POST`, the last with a JSON or form body of up to 16 KiB. It cannot set cookies or headers, and `PUT`, `PATCH` and `DELETE` do not exist for it. What it cannot send, it records as a lead.

Code classifies each request from its contents. The model's own description is never used.

| Request | Handling |
| --- | --- |
| Ordinary path and parameters | `active_api_probe` (L1): sent if the engagement allows automatic L1 |
| Anything else: quotes, markup, `..`, URLs, IP addresses, SQL keywords, a state-changing verb | `exploit_attempt` (L2): sent only if `--preset` covers it |
| Any `POST` that is not refused below | `api_post_request` (L2): sent only if `--preset` lists this type |
| A destructive verb in the path, a parameter or a body field, percent-encoded or JSON-escaped | Never sent |
| A `POST` to the login path, one with a password or one-time-code field, a GraphQL mutation, a method override, or a body that cannot be parsed | Never sent |

> [!WARNING]
> A `POST` can change data even when nothing in it says so: `POST /api/orders` may simply create an order. The checks above catch what is recognisable. Limit the preset to paths where a stray record is acceptable, and also block deletion in front of the target if a mistake would matter.

An [approver creates the preset](AUTH_AND_APPROVALS.md) in advance, with the action types it covers, a target prefix and a maximum risk. A preset that lists only `exploit_attempt` does not cover `POST`. Every use produces one approval for one exact request. A preset cannot exceed the engagement's own maximum risk, and an L2 engagement is needed for exploit attempts at all.

The kill switch and the mission's expiry are checked before every model call and every request.

## Testing as a logged-in user

Pass `--identities` to test what one account can reach that belongs to another. The file is the same one `mission run` uses:

```yaml
base_url: https://app.example.com
login:
  path: /api/login
  body: '{"email": "{username}", "password": "{password}"}'
  session_cookies: [session]
identities:
  - name: alice
    credentials: {username: "${ALICE_USER}", password: "${ALICE_PASSWORD}"}
    owns: ["/api/orders/1001"]
  - name: bob
    credentials: {username: "${BOB_USER}", password: "${BOB_PASSWORD}"}
    owns: ["/api/orders/1002"]
```

- **Credentials stay out of the conversation.** The model sees an account's name, role and what it owns. The password, cookie and token are added as a request leaves, and masked out of the response before it is stored or shown. Values shorter than six characters are not masked, because they would match ordinary text. A new token of an unknown format that the target puts in a response body is not recognised either.
- **Every account must log in before the hunt starts.** If one cannot, the hunt does not start and no model is called. A failed login is never repeated, so the account is not locked by retries.
- **An expired session is not mistaken for access control.** On a 401 or a redirect to the login page, the account logs in again and the read is repeated once. If it is refused again, the refusal is real. A `POST` is not repeated automatically. A target that answers 403 when a session ends is not recognised.
- **A session is only sent to the origin in `base_url`**, even if the scope allows other hosts.
- Logins count against the request budget and are written to the audit log as `hunt.identity_login`.

The verifier has to use the account named in the claim. A verdict reached with another account is sent back.

Evidence for these requests uses the schema `http-v2`, which adds the body, its content type and the account's name. Plain reads are still `http-v1`.

## How a claim becomes a finding

1. **The claim is checked by code.** The cited responses must have been captured in this run. The quoted proof must appear word for word in the payload response and must not appear in the control response. The two requests must be to the same endpoint, with the same method, differing only in the query, the body, the account or one path segment. High and critical claims must have a control.
2. **A verifier tests it.** It sees what was claimed and where, but not the hunter's reasoning. It must send its own requests. A verdict that cites anything else, or another endpoint, is not accepted.
3. **A person decides.** Nothing is marked `verified` automatically.

| Verdict | Finding status |
| --- | --- |
| confirmed | `pending_verification` |
| refuted | `rejected` |
| insufficient, or the verifier never reached a verdict | `needs_manual_review` |

The verifier's written reason is a model's statement. Rely on the evidence IDs, not on its description of what it did.

## Reading the result

A run that was cut short and a target with nothing wrong both produce an empty list, so the outcome is always stated. Only `finished` means the hunt ran to its end. The others are `refused`, `cost_exhausted`, `tokens_exhausted`, `max_turns`, `output_truncated`, `schema_failed`, `ended_without_finish`, `unexpected_stop`, `api_error`, `halted` and `no_requests`.

| Exit code | Meaning |
| --- | --- |
| 0 | The hunt finished and every claim was tested |
| 1 | The hunt did not start |
| 3 | The hunt or a verification was cut short, or an account could no longer log in |

## Cost

- The conversation only grows, so the provider's prompt cache covers earlier turns. `cache_read_tokens` in the report shows whether it did.
- The hunter may spend 60% of the limit. The rest is kept for verification.
- Before each call, the price is estimated as if nothing were cached. A hunt therefore stops somewhat below its limit. A provider-side fallback bills two attempts and can pass the limit by that one call.
- The mission's `llm_tokens_per_day` also applies. It counts new input and output, not cache reads.
- A model without a known price is charged at a high estimate, and the report says so.

## Limits

- It has been measured on one target only: the Next.js application of DynAST-Bench, which has 40 documented weaknesses, with `claude-opus-5-6` and two ordinary accounts. See the table below. One application says little about others, and two runs are too few to compare settings. The automated tests use a scripted model; they show that the controls hold, not how much a model finds.
- It can leave lasting changes. In the second run it proved a privilege escalation by making a test account an administrator, which it could not undo. Do not list `api_post_request` in a preset for a system where that is unacceptable. Read `hunter_statement` in the JSON report for the records it says it left behind.
- It cannot set request headers, send `PATCH`, or send requests in parallel, so weaknesses that need these are recorded as leads.
- The checks show that a claim is supported by responses, not that its severity is right.
- Masking of personal data covers two kinds of identifier, and only when they are written in the usual form.
- An application that needs an anti-forgery token in a header cannot be sent a `POST`. A token in a form field works.
- There is no browser, so script that runs in the page is read but not executed.

| Run on 2026-12-31 | Outcome | Claims confirmed | Of the 40 documented | Requests | Cost |
| --- | --- | --- | --- | --- | --- |
| Limit of $5 | `cost_exhausted` | 16 of 16 | 14 | 253 | $3.57 |
| Limit of $500 | `finished` | 18 of 18 | 15 | 259 | $4.54 |

Every confirmed claim was also reproduced with a separate script. The claims outside the 40 were real but not in the answer key. A larger limit changed little: what remained mostly needed a browser, custom headers, or `PATCH`.
