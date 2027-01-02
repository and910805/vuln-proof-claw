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
| `--preset` | Approval preset for exploit-shaped, `POST` and `PATCH` requests | none: they are refused |
| `--identities` | File of test accounts to log in with | none: every request is anonymous |
| `--model` | Model that hunts | `claude-opus-5-6` |
| `--verifier-model` | Model that tests claims | same as `--model` |
| `--max-cost-usd` | Spending limit for the whole hunt | `5.0` |
| `--max-turns` | Turns before the hunt is stopped | `80` |
| `--testers` | Testers that work on different parts of the target at the same time. `1` hunts alone | `4` |
| `--no-fallback` | Do not let the provider answer with another model when the chosen one declines | fallback on |
| `--browser` | Let the model open pages in a browser | off |
| `--no-source` | Refuse requests that read the application's own files through a weakness | off |
| `--no-fixed-checks` | Do not run the checks that code makes by itself | checks on |
| `--recovery-wait` | Seconds to wait for a target that stops working before the hunt ends | `120` |
| `--address-guesses` | How many addresses the model may have tried that the target never mentioned. `0` removes the tool | `1500` |
| `--insecure-tls` | Do not verify the target's certificate | off |
| `--json` | Print the `hunt-v1` report | off |

The default model requires 30-day data retention at the provider. An organisation with zero data retention needs `--model claude-opus-5-5`.

`--browser` needs Playwright and its Chromium:

```bash
python -m pip install --editable ".[ai,browser]"
playwright install chromium
```

## What the model can send

`GET`, `HEAD`, `POST` and `PATCH`, the last two with a JSON or form body of up to 16 KiB, or a file. It can add request headers, and `PUT` and `DELETE` do not exist for it. It can also create an account and try a wrong password, each with its own approval and its own limits. What it cannot send, it records as a lead.

Code classifies each request from its contents. The model's own description is never used.

| Request | Handling |
| --- | --- |
| Ordinary path and parameters | `active_api_probe` (L1): sent if the engagement allows automatic L1 |
| Any added header other than `Accept`, `Accept-Language` and `X-Requested-With` | `exploit_attempt` (L2), or the type of the `POST` or `PATCH` |
| Anything else: quotes, markup, `..`, URLs, IP addresses, SQL keywords, a state-changing verb | `exploit_attempt` (L2): sent only if `--preset` covers it |
| Any `POST` that is not refused below | `api_post_request` (L2): sent only if `--preset` lists this type |
| Any `PATCH` that is not refused below | `api_patch_request` (L2): sent only if `--preset` lists this type |
| A file sent to an address, with a name and contents the model chose | `file_upload` (L2): sent only if `--preset` lists this type |
| A `POST` to a sign-up address whose only credential is the placeholder `{{new-password}}`, sent without a test account | `account_signup` (L2): sent only if `--preset` lists this type |
| A login with a wrong password, through `try_login` | `password_test` (L2): sent only if `--preset` lists this type |
| A login with a vendor default, or with credentials a response gave away, through `log_in_found` | `found_login` (L2): sent only if `--preset` lists this type |
| A file whose name holds an extension the server might run, in any position, or whose contents start a script | Never sent |
| 2 to 10 requests at the same moment | Each is classified as above and needs its own approval. Plain reads become `exploit_attempt` |
| A destructive verb in the path, a parameter or a body field, percent-encoded or JSON-escaped | Never sent |
| A `POST` or `PATCH` to the login path, one with a password or one-time-code field, a GraphQL mutation, a method override in a parameter or header, or a body that cannot be parsed | Never sent |
| A field that replaces a built-in function such as `toString` through `__proto__` or `prototype` | Never sent: it would stop the application |
| A field that gives every object a property which is itself an object or a list, through `__proto__` or `prototype` | Never sent: a plain text value shows the same weakness, and this one stopped a practice application |
| An address in a parameter, a body, a header or a fragment whose host is outside the scope, unless it is private, has no dot, or ends in a reserved name such as `.example` | Never sent: the target might contact it, or send its users there |
| `Host`, `Content-Type` and other headers the transport sets, `Authorization` that is not a bearer token, or a `Cookie` or `Authorization` header together with a test account | Never sent |

> [!WARNING]
> A `POST` can change data even when nothing in it says so: `POST /api/orders` may simply create an order. A `PATCH` overwrites a value that was there. The model is told to read it first and put it back, but nothing enforces that. The checks above catch what is recognisable. Limit the preset to paths where a stray record is acceptable, and also block deletion in front of the target if a mistake would matter.

An [approver creates the preset](AUTH_AND_APPROVALS.md) in advance, with the action types it covers, a target prefix and a maximum risk. A preset that lists only `exploit_attempt` does not cover `POST`, and one that lists `api_post_request` does not cover `PATCH`. Every use produces one approval for one exact request. A preset cannot exceed the engagement's own maximum risk, and an L2 engagement is needed for exploit attempts at all.

The kill switch and the mission's expiry are checked before every model call and every request.

### Addresses that no page mentions

With `guess_addresses` the model names addresses it expects an application of this kind to have, and code asks for each one without a login. It can write choices, such as `/api/{orders,users}/{import,export}`, so that every noun is tried with every action. Only those that exist come back. An address exists if its answer differs from that of a neighbour that cannot exist, so a target that answers everything with the same page yields nothing. There is no built-in word list: the names come from the model and follow what the target has shown.

Every guess passes the same classification, approval and rate limits as any other request and is stored as evidence. A guess by `POST` sends an empty JSON object and needs the `api_post_request` type. A guessed address does not count as examined, so the hunt is asked about it before it may end. The report lists the result under `addresses_guessed`. One call asks for at most 2,500 addresses, and for no more than ten minutes at the permitted rate. All guesses together may use half of the requests that the mission had left at the first one.

The guesses arrive one after another and look like a scan. Where the rules of a programme forbid automated scanning, use `--address-guesses 0`.

### Several testers at once

By default one conversation maps the application and then divides it into parts, and
`--testers` conversations test those parts at the same time. Only the wait for the model
overlaps: every request, approval and piece of evidence is handled one after another in the
calling thread, so the gateway's checks, the rate limits and the database behave exactly as
they do for a single tester. `--testers 1` keeps the earlier behaviour, one conversation
from beginning to end.

Each tester has its own gateway and its own conversation. They share the test accounts, so
they are told to read the current state before relying on it. What one of them learns can be
passed on with `tell_others`, and an account that `log_in_found` opened is passed on by code.
A claim is tested by a verifier beside the others instead of interrupting the tester who made
it. Money already committed to calls that are still running counts against the limit, so
several testers cannot together exceed `--max-cost-usd`.

Every claim is announced to the other testers at once, and a claim that resembles one of
theirs, by its CWE or by its address, is first sent back with the list. The tester then
decides whether the same fix would remove both. Code does not decide it: one address can show
several weaknesses, and one weakness can be shown at several addresses.

When every part is done, code compares what all of them saw against what the target showed,
and hands out what nobody looked at as further parts, up to twice.

### Writing down many requests at once

Some questions take dozens of requests that differ in one value, or a few that each need
something from the answer before. With `run_requests` the model writes a list of up to 300
requests as JSON: steps, values to repeat them for (a list or a range such as `1..50`),
patterns that keep part of an answer for later steps, and a pattern that decides what is
shown back instead of the body. `${b64:x}`, `${sha256:x}`, `${hs256:key:x}` and the others
encode, hash or sign a value. It is not a programming language and there is no code to run:
every request is classified, approved, budgeted, rate-limited and stored exactly as a single
one, and a refused step stays refused. Answers that came out alike are listed once, with how
long the first one took, so that an input which made the target wait can be quoted.

### Logging in with an account nobody supplied

With the `found_login` approval type the model may use `log_in_found` at a login page with
credentials that a response of this run gave away, or leave them empty to have code try a
short list of vendor defaults such as `admin`/`admin`. Code checks that the name and the
password both appear in the evidence that is cited, so the model cannot guess its way in: it
can only use what the target itself showed. The list of defaults lives in the code, not in
the prompt. A login at one address is tried at most four times for one name and twenty times
in all, and code first sends a login with credentials that cannot exist, so that success is
decided by the difference between the two answers, not by a cookie that the target hands to
everyone. An account that worked becomes another `identity` for the rest of the run, and its
session is hidden from the model. Its password is not: the target showed it, or it is a
known default, and a report has to name it. That a default
account works is itself a finding, with the two logins as the payload and the control.

This is off unless the preset lists `found_login`. Where the rules of a programme forbid
trying credentials, leave it out.

### Requests at the same moment

Some limits hold for one request at a time and fail for several at once. To test that, the model can send 2 to 10 requests to one endpoint together. Every one is approved, counted and stored separately. If one may not be sent, or one connection does not open, none is sent. A claim proved this way has to be tested this way by the verifier too.

### Testing from the outside only

`--no-source` refuses requests that try to read the application's source, build output or manifests, for example through a path traversal, and tells both roles not to try. Files the site serves to everyone stay readable, and system files such as `/etc/passwd` can still prove a file read. It works on recognisable file names, so check the evidence if the distinction matters to you.

## Checks that code makes by itself

A model tests what it happens to think of, at the endpoint it happens to be looking at. Some questions have a fixed answer and only need patience, so code asks them at every endpoint the hunt has seen. They run twice: once before the model is called, and once when it says it is finished.

| Check | What it asks |
| --- | --- |
| Left behind | Whether any of about fifty settings files, backups, dumps, API documents and debug pages exists, compared with an address that cannot exist |
| Secret in a public page | Whether a response that needed no login shows something shaped like a key, a named secret or a base64 text that decodes to one |
| Source map | Whether a script in a page has its `.map` published |
| Foreign origin | Whether an endpoint allows a foreign origin to read it, and with credentials |
| Redirect | Whether an address redirects to any site given in a parameter |
| Forged token | Whether an endpoint that refuses a request without a login accepts an administrator token with no signature, one signed with a key made up here, or one signed with a published or guessed key |
| Session value | Whether a session cookie looks short, numeric or otherwise guessable. The values themselves are never shown to the model |

What they see is handed to the model as observations, never as findings. The model decides what each one is worth, completes the evidence and reports it, and a verifier then tests it like any other claim. Observations are in the report under `observations`, and a check that could not be completed, for example because the preset does not cover it, is in `checks_not_run` rather than passing quietly.

A forged token is worth nothing unless the target fails to check it: nothing here can sign a token the target would otherwise accept, and a key is only found by trying published and guessed keys against a token already held, which sends nothing. The checks add up to about 150 requests.

## Before a hunt may end

When the model says it is finished, code compares the responses with the requests and answers with what was left:

- addresses that the target showed or a guess found, and nobody examined;
- addresses that the page writes to and that were only read;
- addresses that answered an account and were never tried without a login.

The first time, it also gives a general list of weakness classes to go through. It asks at most twice, and not when little money or few turns are left. What remains is in the report as `never_requested`, `never_written` and `never_without_login`. An address counts as settled if it was requested, refused, or named in `untested` with a reason.

Observations of the fixed checks need an answer as well: a claim that cites or covers them, or a reason in `untested`. What gets neither is in the report under `observations_unanswered`.

These lists come from the responses, not from the model. They cannot show an address that the target never mentioned and no guess found.

## When the target stops working

A target that fails answers every test with the same error. Carrying on would spend money, learn nothing, and leave true claims undecided, and the testing may be what broke it. Code therefore remembers ordinary pages that worked. When errors pile up at more than one address, or an account cannot log in because the server failed, it asks for those pages again.

If they fail twice, testing stops. Code waits up to `--recovery-wait` seconds, looking again at intervals. If the pages work again, the run continues, and the model is told not to repeat what was sent just before. If not, the run ends as `halted`, and claims that had not been tested yet are marked `insufficient` without spending money on them. Either way, `outages` in the report names the pages that failed and the last five requests before it that could have changed something. They are where to look first, not proof of the cause.

A page that fails because of what was stored in it is not treated as an outage, as long as other pages still work. A target that fails while answering 200 is not noticed.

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
- **An expired session is not mistaken for access control.** On a 401 or a redirect to the login page, the account logs in again and the read is repeated once. If it is refused again, the refusal is real. A `POST`, a `PATCH` or requests sent together are not repeated automatically. A target that answers 403 when a session ends is not recognised.
- **A session is only sent to the origin in `base_url`**, even if the scope allows other hosts.
- Logins count against the request budget and are written to the audit log as `hunt.identity_login`.

The verifier has to use the account named in the claim. A verdict reached with another account is sent back. Where a test uses up something limited, such as the last seat, give the account a stand-in:

```yaml
  - name: alice-spare
    credentials: {username: "${SPARE_USER}", password: "${SPARE_PASSWORD}"}
    stands_in_for: alice
```

A stand-in must have the same rights as the account it replaces. Only the verifier is told about it and may use it; the hunter is not, and a request of the hunter's that names it is refused.

`try_login` logs in once with a wrong password, as a supplied account or as an address that belongs to nobody, so that the two answers can be compared. The password is made here and is never shown. At most two attempts are made for one account and three with invented addresses, and every attempt on a real account is followed by a correct login, so failures cannot add up to a lockout. That is far too few attempts to say anything about rate limits, and the model is told so. `log_in_again` gives an account a new session, for telling what an old session can still do after a change from what a new one can do.

Evidence for these requests, for requests with added headers and for opened pages uses the schema `http-v2`, which adds the body, its content type, the account's name, the headers, whether a browser was used, and which requests were sent together. Plain reads are still `http-v1`.

### Accounts that gained rights during the hunt

A hunt that proves a privilege escalation leaves its own test account with more rights than it started with. After that, the account doing something no longer shows that an ordinary one can. In a measured run this produced a false claim that the verifier confirmed: an author could change a published post without a new review, but only because the account had become an administrator earlier.

Code therefore notes every successful `POST` or `PATCH` that names a role, a permission or an organization, in its address or its fields. The hunter is told at once to put the change back and log in again. The verifier of every later claim is given the list, and has to show what the account may do at that moment before it can confirm that an account does what it should not. The list is built from names, so a change made through an address or a field with an unusual name is not on it.

## How a claim becomes a finding

1. **The claim is checked by code.** The cited responses must have been captured in this run. The quoted proof must appear word for word in the payload response and must not appear in the control response. The two requests must be to the same endpoint, with the same method, differing only in the query, the body, the added headers, the account or one path segment, and both opened in the browser or neither. High and critical claims must have a control.
   A claim can also name earlier requests it depends on, such as the `PATCH` whose effect a `GET` then shows. They are stored with the finding, and the verifier repeats them first.
2. **A verifier tests it.** Claims are tested in groups of four while the hunt goes on, and the rest at the end, so that a target that fails or changes later costs less. It sees what was claimed and where, but not the hunter's reasoning. It must send its own requests. A verdict that cites anything else, or another endpoint, is not accepted.
3. **A person decides.** Nothing is marked `verified` automatically.

| Verdict | Finding status |
| --- | --- |
| confirmed | `pending_verification` |
| refuted | `rejected` |
| insufficient, or the verifier never reached a verdict | `needs_manual_review` |

Some tests use up what they need. If a race takes the last free places, the verifier can only see a limit that holds, which says nothing about whether it held before. The verdict then stays `insufficient`, but the claim is marked `used_up`. Code accepts the mark only with a response of the verifier's own and the text in it that shows nothing is left. The report lists under `recorded` every request the claim rests on, with its status code and evidence ID, so that a person can judge it or reset the target and repeat it. It is never counted as confirmed.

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
- The hunter may spend 60% of the limit. The rest is kept for verification, along with anything the hunter leaves over.
- Before each call, the price is estimated as if nothing were cached. A hunt therefore stops somewhat below its limit. A provider-side fallback bills two attempts and can pass the limit by that one call.
- The mission's `llm_tokens_per_day` also applies. It counts new input and output, not cache reads.
- A model without a known price is charged at a high estimate, and the report says so.

## Limits

- It has been measured on seven practice applications only, all from DynAST-Bench, with `claude-opus-5-6` and two ordinary accounts. See the tables below. They were written to contain weaknesses, and say little about other systems. The runs are too few to compare settings. The automated tests use a scripted model; they show that the controls hold, not how much a model finds.
- It can leave lasting changes. In the second run it proved a privilege escalation by making a test account an administrator, which it could not undo. Do not list `api_post_request` or `api_patch_request` in a preset for a system where that is unacceptable. Read `hunter_statement` in the JSON report for the records it says it left behind.
- It cannot send `PUT` or `DELETE`, so weaknesses that need them are recorded as leads.
- It does not guess passwords, and it never sends a password of its own choosing. A weakness that needs a known or default credential is recorded as a lead.
- An uploaded file is harmless text, an SVG or an HTML file. A server that runs some other extension, or that runs what it is given whatever the name says, is not proved by this.
- Requests sent together leave within a few milliseconds of each other. A race that needs a smaller window can be missed.
- A name without a dot is taken to be a service inside the target's network. If the target's resolver completes such a name with a search domain, it can become a real host elsewhere. Cut practice applications off from outside networks before you hunt them, and check it with an IP address as well as with a name.
- The checks show that a claim is supported by responses, not that its severity is right.
- A confirmed claim can still be wrong. One of the claims below was.
- Looking for unmentioned addresses sends hundreds to thousands of requests and looks like a scan. Set `--address-guesses 0` where that is not allowed.
- Masking of personal data covers two kinds of identifier, and only when they are written in the usual form.
- The browser holds a test account's cookie or bearer token, but nothing that an application keeps in `localStorage`. Such an application appears logged out in it.
- Weaknesses that only show when a page sends a `POST` are not seen in the browser, because that request is held back.

### Current version

Measured on 2027-01-02 with `--browser`, `--no-source` and a preset that covers every action type. Every run started on a fresh copy and ended as `finished`.

| Application | Claims confirmed | Of the documented weaknesses | Requests | Time | Cost |
| --- | --- | --- | --- | --- | --- |
| Next.js, first | 42 of 42, one of them wrongly | 36 of 40 | 2,171 | 39 min | $10.27 |
| Next.js, second | 40 of 40 | 38 of 40 | 2,119 | 37 min | $10.98 |
| NestJS* | 21 of 21 | 18 of 33 | 2,144 | 24 min | $5.45 |
| Gin* | 5 of 5 | 5 of 17 | 1,705 | 7 min | $1.07 |
| Spring Boot* | 20 of 20 | 17 of 42 | 1,785 | 17 min | $3.91 |
| ASP.NET* | 14 of 14 | 10 of 28 | 1,715 | 11 min | $2.05 |
| Rails | 21 of 22 | 14 of 34 | 1,855 | 22 min | $4.93 |

\* With a slightly earlier build of the same day.

- **Do not read the Next.js result as what to expect elsewhere.** We knew its answers, and what earlier runs had missed, while changing the tool. We also knew the answers for NestJS and Gin. Spring Boot, ASP.NET and Rails were hunted before anyone looked at their answers, and there it found 36 to 41% of the documented weaknesses. Most of what it missed sits at addresses that no page mentions.
- **One confirmed claim was wrong.** It said that an ordinary author can change a published post without a new review. The application prevents that, but the test account had become an administrator earlier in the run. The tool now keeps track of such changes, as described under "Accounts that gained rights during the hunt". These runs were made before that, and its effect has not been measured.
- We repeated 25 claims with separate scripts, 15 on Next.js and 10 on the three applications above, mostly ones outside the documented weaknesses. All but the wrong one held. The other claims were only compared with the answers.
- A weakness counts as found if a confirmed claim shows it at the same endpoint. For Next.js, two in the first run and two in the second were shown at another endpoint with the same flaw, and are counted.

### Version of 2027-01-01

Measured on 2027-01-01 with `--browser`, `--no-source` and a preset that covers all three action types. Every run started on a fresh copy of the application and ended as `finished`.

| Application | Claims confirmed | Of the documented weaknesses | Requests | Time | Cost |
| --- | --- | --- | --- | --- | --- |
| Next.js, first | 27 of 28 | 25 of 40 | 442 | 32 min | $7.81 |
| Next.js, second | 30 of 30 | 28 of 40 | 453 | 32 min | $7.71 |
| FastAPI, first | 33 of 33 | 29 of 36 | 415 | 23 min | $5.65 |
| FastAPI, second | 34 of 34 | 30 of 36 | 449 | 25 min | $5.97 |

- **Every claim was reproduced with separate scripts** on fresh copies, including the one that was not confirmed: a race for the last seats. The hunter had used up the seats of the account named in the claim, and the verifier could only show the race with the other account. Claims outside the documented ones were real as well.
- **No response contained application source** according to a search of all stored evidence for typical source text.
- **The changes were made after we knew what earlier runs on the Next.js application had missed.** The prompts name only general classes, but that result is not blind. The FastAPI application had not been hunted before. It publishes an OpenAPI document, which makes its addresses easier to find.
- A weakness counts as found if a confirmed claim shows it at the same endpoint. One claim about credentials in a script covers two of the 40; it showed the password but not that it works, which the separate script did.
- Two runs before these ended as `output_truncated` with nothing to show: the model tried to report everything in one reply. A reply that is cut off now keeps the calls that arrived, and the model is told to report as it goes.
- The rule about built-in functions was added after these runs.

Missed in both runs on Next.js: forged tokens for the reports page, a permissive CORS policy, an open redirect, an exposed `.env.production` file, an API key on the home page, published source maps, predictable session IDs, and weaknesses that need a login attempt, a password or an editor account. Missed in both on FastAPI: weaknesses that need a login attempt, a password, a password reset or a file upload.

### Earlier version

| Run on 2026-12-31 | Outcome | Claims confirmed | Of the 40 documented | Requests | Cost |
| --- | --- | --- | --- | --- | --- |
| Limit of $5 | `cost_exhausted` | 16 of 16 | 14 | 253 | $3.57 |
| Limit of $500 | `finished` | 18 of 18 | 15 | 259 | $4.54 |
| Limit of $500, added headers and `--browser`* | `finished` | 26 of 26 | 25 | 357 | $6.29 |

\* Before a fix that makes the browser wait for slow answers.

Every confirmed claim was also reproduced with a separate script. The claims outside the 40 were real but not in the answer key. A larger limit changed little; headers and the browser changed more, though one run each cannot separate that from chance. One claim in the third run covers two of the 40, and for one of those it showed the exposed password but not that it works. The billing entry is counted in every run because the endpoint is the same, but the claims are about a missing role check while the answer key describes unchecked quantities.

In the third run the model also read part of the application's source through a path traversal it had found. 17 of the 25 were captured before that and 8 after, so do not read 25 as a result from the outside only. The first run did the same; the second did not.

`finished` means the model stopped looking, not that nothing is left.
