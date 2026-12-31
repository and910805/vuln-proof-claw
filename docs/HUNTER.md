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
| `--browser` | Let the model open pages in a browser | off |
| `--insecure-tls` | Do not verify the target's certificate | off |
| `--json` | Print the `hunt-v1` report | off |

The default model requires 30-day data retention at the provider. An organisation with zero data retention needs `--model claude-opus-5-5`.

`--browser` needs Playwright and its Chromium:

```bash
python -m pip install --editable ".[ai,browser]"
playwright install chromium
```

## What the model can send

`GET`, `HEAD` and `POST`, the last with a JSON or form body of up to 16 KiB. It can add request headers, and `PUT`, `PATCH` and `DELETE` do not exist for it. What it cannot send, it records as a lead.

Code classifies each request from its contents. The model's own description is never used.

| Request | Handling |
| --- | --- |
| Ordinary path and parameters | `active_api_probe` (L1): sent if the engagement allows automatic L1 |
| Any added header other than `Accept`, `Accept-Language` and `X-Requested-With` | `exploit_attempt` (L2), or `api_post_request` for a `POST` |
| Anything else: quotes, markup, `..`, URLs, IP addresses, SQL keywords, a state-changing verb | `exploit_attempt` (L2): sent only if `--preset` covers it |
| Any `POST` that is not refused below | `api_post_request` (L2): sent only if `--preset` lists this type |
| A destructive verb in the path, a parameter or a body field, percent-encoded or JSON-escaped | Never sent |
| A `POST` to the login path, one with a password or one-time-code field, a GraphQL mutation, a method override in a parameter or header, or a body that cannot be parsed | Never sent |
| `Host`, `Content-Type` and other headers the transport sets, `Authorization` that is not a bearer token, or a `Cookie` or `Authorization` header together with a test account | Never sent |

> [!WARNING]
> A `POST` can change data even when nothing in it says so: `POST /api/orders` may simply create an order. The checks above catch what is recognisable. Limit the preset to paths where a stray record is acceptable, and also block deletion in front of the target if a mistake would matter.

An [approver creates the preset](AUTH_AND_APPROVALS.md) in advance, with the action types it covers, a target prefix and a maximum risk. A preset that lists only `exploit_attempt` does not cover `POST`. Every use produces one approval for one exact request. A preset cannot exceed the engagement's own maximum risk, and an L2 engagement is needed for exploit attempts at all.

The kill switch and the mission's expiry are checked before every model call and every request.

## Opening pages in a browser

With `--browser`, the model can also open one page at a time in a fresh Chromium. The page's script runs, and the evidence is a report of what happened: dialogs that script opened, requests the page made, the console, the visible text and the document afterwards.

- **Opening a page is a `GET`** and is classified, approved and recorded like one. The part after `#` is checked too. Every request the page makes counts against the budget and is held to the engagement's scope.
- **A page can read but not write.** Requests other than `GET` and `HEAD` that its script tries to make are held back and listed in the report, as are `GET` requests whose path names a change.
- **A dialog is proof that script ran.** Markup that only appears in the response is not. A claim proved in the browser has to be tested in the browser by the verifier as well.
- The page has two seconds without activity before the report is taken, and up to ten more if an answer is still outstanding.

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

Evidence for these requests, for requests with added headers and for opened pages uses the schema `http-v2`, which adds the body, its content type, the account's name, the headers, and whether a browser was used. Plain reads are still `http-v1`.

## How a claim becomes a finding

1. **The claim is checked by code.** The cited responses must have been captured in this run. The quoted proof must appear word for word in the payload response and must not appear in the control response. The two requests must be to the same endpoint, with the same method, differing only in the query, the body, the added headers, the account or one path segment, and both opened in the browser or neither. High and critical claims must have a control.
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

- It has been measured on one target only: the Next.js application of DynAST-Bench, which has 40 documented weaknesses, with `claude-opus-5-6` and two ordinary accounts. See the table below. One application says little about others, and three runs are too few to compare settings. The automated tests use a scripted model; they show that the controls hold, not how much a model finds.
- It can leave lasting changes. In the second run it proved a privilege escalation by making a test account an administrator, which it could not undo. Do not list `api_post_request` in a preset for a system where that is unacceptable. Read `hunter_statement` in the JSON report for the records it says it left behind.
- It cannot send `PATCH` or send requests in parallel, so weaknesses that need these are recorded as leads.
- The checks show that a claim is supported by responses, not that its severity is right.
- Masking of personal data covers two kinds of identifier, and only when they are written in the usual form.
- The browser holds a test account's cookie or bearer token, but nothing that an application keeps in `localStorage`. Such an application appears logged out in it.
- Weaknesses that only show when a page sends a `POST` are not seen in the browser, because that request is held back.

| Run on 2026-12-31 | Outcome | Claims confirmed | Of the 40 documented | Requests | Cost |
| --- | --- | --- | --- | --- | --- |
| Limit of $5 | `cost_exhausted` | 16 of 16 | 14 | 253 | $3.57 |
| Limit of $500 | `finished` | 18 of 18 | 15 | 259 | $4.54 |
| Limit of $500, added headers and `--browser`* | `finished` | 26 of 26 | 25 | 357 | $6.29 |

\* Before a fix that makes the browser wait for slow answers. It has not been measured since.

Every confirmed claim was also reproduced with a separate script. The claims outside the 40 were real but not in the answer key. A larger limit changed little; headers and the browser changed more, though one run each cannot separate that from chance. One claim in the third run covers two of the 40, and for one of those it showed the exposed password but not that it works. The billing entry is counted in every run because the endpoint is the same, but the claims are about a missing role check while the answer key describes unchecked quantities.

In the third run the model also read part of the application's source through a path traversal it had found. 17 of the 25 were captured before that and 8 after, so do not read 25 as a result from the outside only. The first run did the same; the second did not.

Most of what it missed it did notice, and recorded as leads because it could not send the proof: weaknesses that need `PATCH`, parallel requests, a login attempt, or a page that posts messages to another. A permissive CORS policy, an exposed `.env` file and an API key on the home page were among those not noticed at all. `finished` means the model stopped looking, not that nothing is left.
