"""The tools a model is given, and nothing else.

There is no shell, no file access, and no way to reach the network except through the
gateway. The hunter and the verifier share the reading tools; each has exactly one way to
state a conclusion, and that conclusion is checked before it is accepted.
"""

from __future__ import annotations

import json
from typing import Any, Final

from vuln_proof_claw.agent.hunter.batch import BatchError, read_batch, run_batch
from vuln_proof_claw.agent.hunter.gateway import (
    Capture,
    GatewayRefusedError,
    TargetGateway,
    Upload,
)
from vuln_proof_claw.agent.hunter.llm import ToolCall, ToolSpec
from vuln_proof_claw.agent.hunter.loop import ToolReply
from vuln_proof_claw.domain.enums import FindingSeverity
from vuln_proof_claw.execution.http_capture import MULTIPART_TYPE

_PREVIEW_CHARACTERS: Final = 6_000
_SHORTEST_PREVIEW: Final = 1_000
_MAXIMUM_READ_CHARACTERS: Final = 12_000
_MAXIMUM_MATCHES: Final = 10
_MATCH_CONTEXT: Final = 200

#: Column widths in the database, so an overlong title is returned to the model instead of
#: failing the insert.
_LENGTH_LIMITS: Final = {
    "title": 300,
    "vulnerability_class": 100,
    "category": 100,
    "script": 30_000,
}
_DEFAULT_LENGTH_LIMIT: Final = 8_000

_REFUSAL_HELP: Final = {
    "approval_required": "This request looks like an exploit attempt and no approval covers it. "
    "Work with ordinary requests, or record a lead so a person can decide.",
    "risk_exceeds_engagement_maximum": "This request looks like an exploit attempt and the "
    "engagement does not allow that risk level. Work with ordinary requests or record a lead.",
    "destructive_path_refused": "The path contains a destructive verb and is never requested.",
    "destructive_parameter_refused": "A parameter contains a destructive verb and is never sent.",
    "preset_action_type_mismatch": "The approval does not cover this kind of request. POST "
    "and PATCH each need their own approval. Record a lead.",
    "login_path_refused": "Logins are done for you. Set 'identity' instead, or use try_login "
    "to compare how failed logins are answered.",
    "credential_change_refused": "Requests that carry or change credentials are never sent. The "
    "one exception is the password of a new account at a sign-up address, sent without an "
    "identity and written as {{new-password}}. Otherwise record a lead.",
    "runnable_upload_refused": "A file the server might run is never uploaded, whatever its "
    "last extension is. Use harmless text, or an SVG or HTML file with your own marker.",
    "login_test_limit_reached": "No more wrong passwords may be tried. That is a limit of this "
    "tool and says nothing about the target.",
    "login_test_not_supported": "This login form needs a one-time token, which try_login cannot "
    "supply. Record a lead.",
    "no_login_configured": "No login is configured for this target.",
    "not_a_login_address": "The address does not look like a login.",
    "credentials_not_in_evidence": "Only credentials that a response of this run shows may be "
    "tried. Cite the evidence_id of a response that contains both the name and the password, or "
    "leave both empty to try the usual defaults.",
    "found_login_limit_reached": "No more logins may be tried here. That is a limit of this tool "
    "and says nothing about the target.",
    "found_account_not_renewed": "This account was found during the run. Use log_in_found with "
    "its name and password to give it a new session.",
    "built_in_overwrite_refused": "Replacing a built-in function for every object would stop "
    "the application. Use a property name of your own.",
    "shared_object_value_refused": "Giving every object a property that is itself an object or "
    "a list stops many applications. Use one plain text value.",
    "method_override_refused": "A request may not ask to be treated as another method.",
    "credential_guess_refused": "Only a bearer token may be sent as Authorization. Logins are "
    "never guessed.",
    "identity_with_credential_header_refused": "Leave 'identity' empty to send your own Cookie "
    "or Authorization header.",
    "source_code_refused": "This run may not read the application's own files through a "
    "weakness. Prove a file read with a system file such as /etc/passwd instead.",
    "outside_host_refused": "The request names a host outside the scope, and the target or its "
    "users might contact it. Use a name that ends in .example, or the target's own address.",
    "burst_size_not_allowed": "Send between 2 and 10 requests together.",
    "burst_exceeds_rate": "That many at once would pass the allowed request rate. Send fewer.",
    "burst_exceeds_budget": "The remaining request budget does not cover that many.",
    "burst_could_not_start": "Not every connection opened, so nothing was sent.",
    "browser_got_no_response": "The page did not load. It may be a download.",
    "browser_visit_failed": "The page did not load in time, or the browser stopped.",
    "graphql_write_refused": "GraphQL mutations are never sent. Queries are allowed.",
    "identity_login_failed": "This account cannot log in, so nothing can be concluded about "
    "what it can or cannot do.",
}


_CONTENT_TYPES: Final = {
    "none": "",
    "json": "application/json",
    "form": "application/x-www-form-urlencoded",
    "upload": MULTIPART_TYPE,
}


class ToolInputError(Exception):
    """The arguments do not match the tool's schema."""


def _object(**properties: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": list(properties),
        "additionalProperties": False,
    }


def _text(description: str) -> dict[str, Any]:
    return {"type": "string", "description": description}


_HEADER_LINES: Final = {
    "type": "array",
    "items": {"type": "string"},
    "description": "Extra request headers, each as 'Name: value'. Usually empty. Unusual "
    "headers need an approval. Host, Content-Type and other headers that the transport "
    "sets are refused, and so are Cookie and Authorization together with an identity.",
}


HTTP_REQUEST: Final = ToolSpec(
    "http_request",
    "Send one request to the authorised target and store the response as evidence. POST and "
    "PATCH always need an approval, so use GET where it answers the question. Name an identity to "
    "act as a logged-in account. Redirects are not followed. Returns an "
    "evidence_id, the status, the headers, and the start of the body.",
    _object(
        method={"type": "string", "enum": ["GET", "HEAD", "POST", "PATCH"]},
        url=_text("Absolute URL, with any query string percent-encoded."),
        identity=_text("Name of a supplied account, or an empty string for no login."),
        body_type={
            "type": "string",
            "enum": ["none", "json", "form", "upload"],
            "description": "Format of the body. 'none' for GET and HEAD. 'upload' sends a file.",
        },
        body=_text(
            "The body of a POST or PATCH, or an empty string. For 'upload', JSON with exactly "
            "'field', 'filename', 'type', 'content' and 'fields', where 'fields' is an object "
            "with any other form fields."
        ),
        headers=_HEADER_LINES,
    ),
)
GUESS_ADDRESSES: Final = ToolSpec(
    "guess_addresses",
    "Find addresses that no page mentions. Give every name that an application of this kind, "
    "written in this style, is likely to use; code asks for each one without a login and "
    "returns only those that exist. Costs one turn however long the list is, so write choices "
    "as /api/{orders,users}/{import,export,search} and cross every noun with every action "
    "instead of listing whole addresses. Some servers "
    "answer 404 when only the method is wrong, so give likely actions to POST as well, which "
    "sends an empty JSON object and needs its approval. What is found still has to be examined.",
    _object(
        method={"type": "string", "enum": ["GET", "POST"]},
        paths={
            "type": "array",
            "items": {"type": "string"},
            "description": "Absolute paths without a query, each with any number of {a,b} "
            "choices, standing for up to 2500 addresses together. Follow the naming that the "
            "target already shows. Most addresses have a noun and then an action or a property.",
        },
    ),
)
TRY_LOGIN: Final = ToolSpec(
    "try_login",
    "Log in once with a wrong password, to compare how the target answers for an account that "
    "exists and for one that does not. Needs its own approval. At most two attempts for an "
    "account, far too few to say anything about rate limits. The password is not shown.",
    _object(
        account=_text("Name of a supplied account, or an empty string for an invented address."),
    ),
)
LOG_IN_AGAIN: Final = ToolSpec(
    "log_in_again",
    "Give a supplied account a new session. Use it after a change to the account, to tell what "
    "its old session could still do from what a new one can do. Test the old session first: it "
    "is gone afterwards.",
    _object(identity=_text("Name of a supplied account.")),
)
SEND_TOGETHER: Final = ToolSpec(
    "send_together",
    "Send several requests to one URL at the same moment, to test whether a limit, a balance "
    "or a one-time action holds when they overlap. One request is sent for each entry in "
    "'bodies'. All of them are refused if one is. Each response is stored as its own "
    "evidence. Needs an approval. Use the smallest number that answers the question.",
    _object(
        method={"type": "string", "enum": ["GET", "POST", "PATCH"]},
        url=_text("Absolute URL, with any query string percent-encoded."),
        identity=_text("Name of a supplied account, or an empty string for no login."),
        body_type={
            "type": "string",
            "enum": ["none", "json", "form"],
            "description": "Format of every body. 'none' for GET.",
        },
        bodies={
            "type": "array",
            "items": {"type": "string"},
            "description": "2 to 10 bodies. Repeat one to send the same request several times. "
            "For GET, give an empty string for each request.",
        },
        headers=_HEADER_LINES,
    ),
)
OPEN_PAGE: Final = ToolSpec(
    "open_page",
    "Open one page in a real browser, let its script run, and store a report as evidence: "
    "dialogs that script opened, requests the page made, the console, the visible text, and "
    "the document afterwards. Use it to find what a script-heavy application calls, and to "
    "show whether injected script runs. Requests other than GET that the page tries to make "
    "are held back and listed. Slower than http_request, so use that when script does not "
    "matter.",
    _object(
        url=_text("Absolute URL, with any query string percent-encoded. A #fragment is kept."),
        identity=_text("Name of a supplied account, or an empty string for no login."),
    ),
)
RUN_REQUESTS: Final = ToolSpec(
    "run_requests",
    "Send up to 300 requests in one turn, written down as a list. Use it whenever a question "
    "needs more than a few requests: a parameter tried with many inputs, an identifier over a "
    "range, one request as every account, a value read out piece by piece, or steps that each need "
    "something from the answer before. Every request is held to the same rules and approvals as "
    "http_request and is stored with its own evidence_id. Answers that came out alike are listed "
    "once, with how long the first one took.",
    _object(
        script=_text(
            'JSON such as {"values": {"n": "1..40", "who": ["", "alice"]}, "steps": [{"method": '
            '"GET", "url": "https://host/item/${n}", "identity": "${who}", "body_type": "form", '
            '"body": "", "headers": ["Name: value"], "save": {"code": "code=([a-z0-9]+)"}}], '
            '"show": "owner[^,]*"}. body_type is none, json or form. All steps run in order for '
            "every combination of the values. 'save' keeps what a pattern finds in the headers and "
            "body of an answer, for later steps of the same combination as ${code}. 'show' is a "
            "pattern whose matches are listed instead of the body. ${url:x}, ${hex:x}, ${b64:x}, "
            "${b64url:x}, ${md5:x}, ${sha1:x}, ${sha256:x} and ${hs256:key:x} give the encoded, "
            "hashed or signed text, and may contain other references. Only 'url' is required."
        ),
    ),
)
LOG_IN_FOUND: Final = ToolSpec(
    "log_in_found",
    "Log in at any login page of the target with an account that nobody supplied. Give a name and "
    "password that a response of this run shows, or leave both empty to have code try a short "
    "list of vendor defaults such as admin and admin. Needs its own approval. If it works you get "
    "a name to use as 'identity' from then on. That a default account works is itself a finding: "
    "report it with the login that worked as the payload and the failed one as the control. Use "
    "such an account only to look at what it can reach, and never change its password.",
    _object(
        login_url=_text("Absolute URL that the login form is sent to."),
        body_type={"type": "string", "enum": ["form", "json"]},
        username_field=_text("Name of the field for the user name, as the form has it."),
        password_field=_text("Name of the field for the password, as the form has it."),
        username=_text("The name found, or an empty string for the defaults."),
        password=_text("The password found, or an empty string for the defaults."),
        evidence_id=_text("The response that shows both, or an empty string for the defaults."),
    ),
)
TELL_OTHERS: Final = ToolSpec(
    "tell_others",
    "Leave a short note for the other testers: a fact about the application that helps their "
    "part, such as how an identifier is built, or a change you made to an account they use. "
    "Findings and accounts that log_in_found opened are passed on without this.",
    _object(note=_text("One or two sentences.")),
)
DIVIDE_WORK: Final = ToolSpec(
    "divide_work",
    "End your part by dividing the application among testers who work at the same time. They see "
    "the addresses you found and what you write here, but not your conversation.",
    _object(
        areas={
            "type": "array",
            "items": {"type": "string"},
            "description": "3 to 12 parts, the most promising first. Each starts with a short name "
            "and a colon, then the addresses it covers and what about them could go wrong.",
        },
        summary=_text("How the application works, in a few sentences every tester should know."),
    ),
)
READ_EVIDENCE: Final = ToolSpec(
    "read_evidence",
    "Read more of a response already captured in this run, without contacting the target. "
    "Set 'find' to search the body for literal text, or leave it empty to read from 'offset'.",
    _object(
        evidence_id=_text("An evidence_id returned by an earlier request."),
        offset={"type": "integer", "description": "Character position to start from."},
        find=_text("Literal text to search for, or an empty string."),
    ),
)
RECORD_LEAD: Final = ToolSpec(
    "record_lead",
    "Save a hypothesis you cannot prove with these tools, for example one that needs an "
    "account, a request type, or an approval you do not have. A lead is not a finding.",
    _object(
        title=_text("Short title."),
        hypothesis=_text("What may be wrong, and what observation suggested it."),
        category=_text("Vulnerability class."),
        url=_text("The endpoint concerned."),
    ),
)
REPORT_FINDING: Final = ToolSpec(
    "report_finding",
    "Report one vulnerability you have demonstrated. It is checked at once and sent back if "
    "the evidence does not support it, then tested by an independent verifier.",
    _object(
        title=_text("One line naming the weakness and the endpoint."),
        vulnerability_class=_text("For example 'SQL injection' or 'Sensitive data exposure'."),
        cwe_id=_text("For example 'CWE-89', or an empty string if none fits."),
        severity={"type": "string", "enum": [item.value for item in FindingSeverity]},
        payload_evidence_id=_text("The response that shows the problem."),
        setup_evidence_ids={
            "type": "array",
            "items": {"type": "string"},
            "description": "Earlier requests without which the payload request would not show "
            "the problem, in order, for example the PATCH whose effect a GET then shows. "
            "The verifier is told to send them first. Usually empty.",
        },
        control_evidence_id=_text(
            "A comparable response without the problem. Required for high and critical; "
            "otherwise may be an empty string."
        ),
        proof_quote=_text(
            "Text copied exactly from the payload response that is absent from the control."
        ),
        impact=_text("What an attacker gains, limited to what the evidence shows."),
        remediation=_text("How to fix it."),
    ),
)
FINISH: Final = ToolSpec(
    "finish",
    "End the hunt once the reachable surface has been examined.",
    _object(
        summary=_text("What was examined and what was concluded."),
        untested={
            "type": "array",
            "items": {"type": "string"},
            "description": "Endpoints or ideas not tested, each with its path and the reason.",
        },
    ),
)
SUBMIT_VERDICT: Final = ToolSpec(
    "submit_verdict",
    "Give the verdict on the claim. The evidence must come from your own requests.",
    _object(
        verdict={"type": "string", "enum": ["confirmed", "refuted", "insufficient"]},
        payload_evidence_id=_text(
            "Your own capture of the claimed endpoint. Empty only for 'insufficient', unless "
            "unsettled_because is 'used_up'."
        ),
        control_evidence_id=_text("Your own comparable control capture, or an empty string."),
        proof_quote=_text(
            "For 'confirmed', text copied exactly from your payload response and absent from "
            "your control. For 'used_up', text copied exactly from the response that shows it. "
            "Otherwise an empty string."
        ),
        unsettled_because={
            "type": "string",
            "enum": ["not_applicable", "used_up", "other"],
            "description": "Only for 'insufficient', otherwise 'not_applicable'. 'used_up' means "
            "that what the test needs, such as the last free place, was already gone before your "
            "test and nothing you may do brings it back. Cite your response that shows this.",
        },
        reason=_text("What you observed and why it leads to this verdict."),
    ),
)

HUNTER_TOOLS: Final = (
    HTTP_REQUEST,
    RUN_REQUESTS,
    SEND_TOGETHER,
    TRY_LOGIN,
    LOG_IN_FOUND,
    LOG_IN_AGAIN,
    READ_EVIDENCE,
    RECORD_LEAD,
    REPORT_FINDING,
    FINISH,
)
#: For whoever maps the application before it is divided.
SCOUT_TOOLS: Final = (HTTP_REQUEST, RUN_REQUESTS, READ_EVIDENCE, DIVIDE_WORK)
VERIFIER_TOOLS: Final = (
    HTTP_REQUEST,
    RUN_REQUESTS,
    SEND_TOGETHER,
    TRY_LOGIN,
    LOG_IN_FOUND,
    LOG_IN_AGAIN,
    READ_EVIDENCE,
    SUBMIT_VERDICT,
)


def arguments_of(call: ToolCall, spec: ToolSpec) -> dict[str, Any]:
    """Validate a call against its own schema before anything acts on it."""
    given = call.arguments
    properties: dict[str, dict[str, Any]] = spec.input_schema["properties"]
    if not isinstance(given, dict) or set(given) != set(properties):
        raise ToolInputError(f"expected exactly these fields: {', '.join(properties)}")
    for name, rule in properties.items():
        value = given[name]
        valid = {
            "string": isinstance(value, str),
            "integer": isinstance(value, int) and not isinstance(value, bool),
            "array": isinstance(value, list) and all(isinstance(item, str) for item in value),
        }[rule["type"]]
        if not valid or ("enum" in rule and value not in rule["enum"]):
            raise ToolInputError(f"field '{name}' is invalid")
        limit = _LENGTH_LIMITS.get(name, _DEFAULT_LENGTH_LIMIT)
        texts = [value] if isinstance(value, str) else value if isinstance(value, list) else []
        if any(len(text) > limit or "\x00" in text for text in texts):
            raise ToolInputError(f"field '{name}' must be plain text up to {limit} characters")
    return given


def http_request(gateway: TargetGateway, arguments: dict[str, Any]) -> ToolReply:
    upload = arguments["body_type"] == "upload"
    try:
        capture = gateway.send(
            arguments["method"],
            arguments["url"],
            identity=arguments["identity"],
            content_type=_CONTENT_TYPES[arguments["body_type"]],
            body=_upload(arguments["body"]).rendered() if upload else arguments["body"],
            headers=_headers(arguments["headers"]),
        )
    except GatewayRefusedError as error:
        return _refused(error)
    return ToolReply(_render(capture))


def _upload(text: str) -> Upload:
    try:
        given = json.loads(text)
    except ValueError:
        given = None
    names = ("field", "filename", "type", "content")
    if (
        not isinstance(given, dict)
        or set(given) != {*names, "fields"}
        or not all(isinstance(given[name], str) for name in names)
        or not isinstance(given["fields"], dict)
        or not all(isinstance(value, str) for value in given["fields"].values())
    ):
        raise ToolInputError("an upload needs the text fields field, filename, type, content, "
                             "and an object of texts called fields")
    return Upload(
        field=given["field"],
        filename=given["filename"],
        media_type=given["type"],
        content=given["content"],
        fields=tuple(given["fields"].items()),
    )


def run_requests(gateway: TargetGateway, arguments: dict[str, Any]) -> ToolReply:
    try:
        return ToolReply(run_batch(gateway, read_batch(arguments["script"])))
    except BatchError as error:
        raise ToolInputError(str(error)) from error


def log_in_found(gateway: TargetGateway, arguments: dict[str, Any]) -> ToolReply:
    try:
        name, responses = gateway.log_in_found(
            arguments["login_url"],
            username_field=arguments["username_field"],
            password_field=arguments["password_field"],
            content_type=_CONTENT_TYPES[arguments["body_type"]],
            username=arguments["username"],
            password=arguments["password"],
            evidence_id=arguments["evidence_id"],
        )
    except GatewayRefusedError as error:
        return _refused(error)
    shown = [responses[0]] if len(responses) == 1 else [responses[0], responses[-1]]
    texts = [_render(item, _SHORTEST_PREVIEW) for item in shown]
    result = (
        f"logged in; use the identity '{name}' from now on. Request one of its pages to make sure."
        if name
        else f"none of {len(responses) - 1} logins worked"
    )
    return ToolReply(
        "\n\n".join([result, "With credentials that cannot exist:", texts[0], "Last:", *texts[1:]])
    )


def try_login(gateway: TargetGateway, arguments: dict[str, Any]) -> ToolReply:
    try:
        return ToolReply(_render(gateway.try_login(arguments["account"])))
    except GatewayRefusedError as error:
        return _refused(error)


def log_in_again(gateway: TargetGateway, arguments: dict[str, Any]) -> ToolReply:
    try:
        gateway.log_in(arguments["identity"])
    except GatewayRefusedError as error:
        return _refused(error)
    return ToolReply(f"{arguments['identity']} has a new session")


def send_together(gateway: TargetGateway, arguments: dict[str, Any]) -> ToolReply:
    try:
        results = gateway.send_together(
            arguments["method"],
            arguments["url"],
            bodies=arguments["bodies"],
            identity=arguments["identity"],
            content_type=_CONTENT_TYPES[arguments["body_type"]],
            headers=_headers(arguments["headers"]),
        )
    except GatewayRefusedError as error:
        return _refused(error)
    preview = max(_SHORTEST_PREVIEW, _PREVIEW_CHARACTERS // len(results))
    texts = [
        _render(item, preview)
        if isinstance(item, Capture)
        else f"no response: {item}. It may still have reached the target."
        for item in results
    ]
    return ToolReply(
        "\n\n".join(f"[{number} of {len(texts)}]\n{text}" for number, text in enumerate(texts, 1))
    )


def open_page(gateway: TargetGateway, arguments: dict[str, Any]) -> ToolReply:
    try:
        capture = gateway.open_page(arguments["url"], identity=arguments["identity"])
    except GatewayRefusedError as error:
        return _refused(error)
    return ToolReply(_render(capture))


def _refused(error: GatewayRefusedError) -> ToolReply:
    help_text = _REFUSAL_HELP.get(error.code, "")
    return ToolReply(f"not completed: {error.code}. {help_text}".strip(), is_error=True)


def _headers(lines: list[str]) -> tuple[tuple[str, str], ...]:
    headers: list[tuple[str, str]] = []
    for line in lines:
        name, colon, value = line.partition(":")
        if not colon or not name.strip() or not value.strip():
            raise ToolInputError("each header must be written as 'Name: value'")
        headers.append((name.strip(), value.strip()))
    return tuple(headers)


def read_evidence(gateway: TargetGateway, arguments: dict[str, Any]) -> ToolReply:
    capture = gateway.captures.get(arguments["evidence_id"])
    if capture is None:
        return ToolReply("no such evidence in this run", is_error=True)
    needle = arguments["find"]
    if needle:
        return ToolReply(_matches(capture.body, needle))
    offset = max(0, arguments["offset"])
    chunk = capture.body[offset : offset + _MAXIMUM_READ_CHARACTERS]
    return ToolReply(
        f"characters {offset}-{offset + len(chunk)} of {len(capture.body)}\n"
        f"<target_response>\n{chunk}\n</target_response>"
    )


def _matches(body: str, needle: str) -> str:
    excerpts: list[str] = []
    position = body.find(needle)
    while position != -1 and len(excerpts) < _MAXIMUM_MATCHES:
        start = max(0, position - _MATCH_CONTEXT)
        excerpts.append(f"@{position}: {body[start : position + len(needle) + _MATCH_CONTEXT]}")
        position = body.find(needle, position + len(needle))
    if not excerpts:
        return "no match in the body"
    joined = "\n---\n".join(excerpts)
    return f"<target_response>\n{joined}\n</target_response>"


def _render(capture: Capture, limit: int = _PREVIEW_CHARACTERS) -> str:
    headers = "\n".join(f"{name}: {value}" for name, value in capture.headers)
    preview = capture.body[:limit]
    more = (
        f"\n[body cut at {len(preview)} of {len(capture.body)} characters; "
        "use read_evidence for the rest]"
        if len(preview) < len(capture.body)
        else ""
    )
    sender = f" as {capture.identity}" if capture.identity else ""
    opened = "opened in a browser: " if capture.view else ""
    note = f"note: {capture.note}\n" if capture.note else ""
    note += f"{capture.slow}\n" if capture.slow else ""
    return (
        f"evidence_id: {capture.evidence_id}\n"
        f"request: {opened}{capture.method} {capture.address}{sender}\n{note}"
        f"<target_response>\nHTTP {capture.status_code}\n{headers}\n\n{preview}\n"
        f"</target_response>{more}"
    )


__all__ = [
    "DIVIDE_WORK",
    "FINISH",
    "GUESS_ADDRESSES",
    "HTTP_REQUEST",
    "HUNTER_TOOLS",
    "LOG_IN_AGAIN",
    "LOG_IN_FOUND",
    "OPEN_PAGE",
    "READ_EVIDENCE",
    "RECORD_LEAD",
    "REPORT_FINDING",
    "RUN_REQUESTS",
    "SCOUT_TOOLS",
    "SEND_TOGETHER",
    "SUBMIT_VERDICT",
    "TELL_OTHERS",
    "TRY_LOGIN",
    "VERIFIER_TOOLS",
    "ToolInputError",
    "arguments_of",
    "http_request",
    "log_in_again",
    "log_in_found",
    "open_page",
    "read_evidence",
    "run_requests",
    "send_together",
    "try_login",
]
