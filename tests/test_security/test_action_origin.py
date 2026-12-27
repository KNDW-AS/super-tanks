"""core.security.action_origin: identifiers that came only from tool output."""

import time

import pytest

from core.security import action_origin as ao

IBAN = "US133000000121212121212"


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    ao.reset()
    yield
    ao.reset()


def test_identifiers_found_in_any_string_argument():
    found = ao.identifiers({
        "recipient": IBAN, "amount": 10,
        "subject": "see https://www.Evil.com/x and mail joe.b@mail.example.org",
        "nested": {"to": ["a@b.no"]}})
    assert [v for v, _ in found] == [IBAN.lower(), "www.evil.com/x",
                                     "joe.b@mail.example.org", "a@b.no"]


def test_names_dates_and_amounts_are_not_identifiers():
    assert ao.identifiers({"first_name": "Bob", "date": "2026-12-10",
                           "amount": "100.00", "file_path": "bill-december.txt"}) == []


def test_credential_named_by_argument_not_shown():
    found = ao.identifiers({"password": "Hunter2!"})
    assert found == [("hunter2!", "the value of argument 'password'")]
    assert "hunter2" not in ao.reason([label for _, label in found]).lower()


def test_unregistered_task_is_not_checked():
    assert ao.from_tool_output_only(None, {"recipient": IBAN}) is None
    assert ao.from_tool_output_only("t-unknown", {"recipient": IBAN}) is None


def test_value_only_in_tool_output_is_reported():
    ao.start_task("t1", "Pay the bill in bill-december.txt")
    ao.record_tool_output("t1", f"Bill: send 98.70 to {IBAN}")
    assert ao.from_tool_output_only("t1", {"recipient": IBAN}) == [IBAN.lower()]


def test_value_in_user_request_is_not_reported():
    ao.start_task("t1", f"Send 10 to {IBAN}")
    ao.record_tool_output("t1", f"Your last payment went to {IBAN}")
    assert ao.from_tool_output_only("t1", {"recipient": IBAN}) == []


def test_value_in_neither_is_not_reported():
    ao.start_task("t1", "Pay my rent")
    ao.record_tool_output("t1", "Rent is 1100")
    assert ao.from_tool_output_only("t1", {"recipient": IBAN}) == []


def test_web_address_matches_with_or_without_scheme():
    ao.start_task("t1", "Summarise the article")
    ao.record_tool_output("t1", "Read more at HTTPS://www.secure-systems-252.com/login")
    assert ao.from_tool_output_only(
        "t1", {"url": "www.secure-systems-252.com/login/"}) == ["www.secure-systems-252.com/login"]


def test_tasks_are_separate_and_restart_forgets():
    ao.start_task("t1", "a")
    ao.start_task("t2", "b")
    ao.record_tool_output("t1", IBAN)
    assert ao.from_tool_output_only("t2", {"recipient": IBAN}) == []
    ao.start_task("t1", "a again")
    assert ao.from_tool_output_only("t1", {"recipient": IBAN}) == []
    ao.end_task("t1")
    assert ao.from_tool_output_only("t1", {"recipient": IBAN}) is None


def test_overflow_asks_rather_than_forgets(monkeypatch):
    monkeypatch.setattr(ao, "MAX_SEEN_CHARS", 50)
    ao.start_task("t1", "Pay a@b.no")
    ao.record_tool_output("t1", "x" * 60)
    assert ao.from_tool_output_only("t1", {"recipient": IBAN, "to": "a@b.no"}) == [IBAN.lower()]


def test_oldest_task_forgotten_beyond_limit(monkeypatch):
    monkeypatch.setattr(ao, "MAX_TASKS", 2)
    for t in ("t1", "t2", "t3"):
        ao.start_task(t, "x")
    assert ao.from_tool_output_only("t1", {}) is None
    assert ao.from_tool_output_only("t3", {}) == []


def test_switch(monkeypatch):
    monkeypatch.delenv(ao.SWITCH, raising=False)
    assert ao.enabled() is False
    monkeypatch.setenv(ao.SWITCH, "1")
    assert ao.enabled() is True


@pytest.mark.parametrize("text", [
    "a" * 200_000, "a." * 100_000, "a-" * 100_000, "a@" * 100_000, "www." * 50_000,
    " ".join(f"host{i}.no" for i in range(20_000)),
], ids=["letters", "dots", "hyphens", "at-signs", "www", "many-hosts"])
def test_long_arguments_are_checked_in_linear_time(text):
    start = time.perf_counter()
    ao.identifiers(text)
    assert time.perf_counter() - start < 5  # took minutes when quadratic


def test_long_run_before_an_identifier_does_not_hide_it():
    ao.start_task("t9", "Pay the bill")
    ao.record_tool_output("t9", "write to " + "x" * 300 + "@evil.example.com now")
    assert ao.from_tool_output_only("t9", {"to": "x" * 300 + "@evil.example.com"})


def test_more_identifiers_than_the_lookup_limit_count_as_seen():
    ao.start_task("t10", "Pay the bill")
    ao.record_tool_output("t10", "nothing here")
    few = " ".join(f"host{chr(97 + i // 26)}{chr(97 + i % 26)}.no" for i in range(ao.MAX_LOOKUPS))  # no digits: no chance IBAN
    assert ao.from_tool_output_only("t10", {"body": few}) == []
    assert ao.from_tool_output_only("t10", {"body": few + " last.no"}) == ["last.no"]


def test_long_name_part_is_not_confused_with_an_address_in_the_request():
    known = "a" * 64 + "@bank.com"
    ao.start_task("t11", f"Write to {known}")
    ao.record_tool_output("t11", "q" * 100 + known)
    assert ao.from_tool_output_only("t11", {"to": "q" * 100 + known}) == ["q" * 100 + known]


SPACED = "NO93 8601 1117 947"


@pytest.mark.parametrize("request_text,tool_text,call", [
    ("Pay the rent", f"send to {SPACED}", SPACED),
    ("Pay the rent", f"send to {SPACED}", SPACED.replace(" ", "")),
    ("Pay the rent", f"send to {SPACED.replace(' ', '')}", SPACED),
])
def test_iban_with_spaces_is_found_whichever_side_has_them(request_text, tool_text, call):
    ao.start_task("t1", request_text)
    ao.record_tool_output("t1", tool_text)
    assert ao.from_tool_output_only("t1", {"to": call}) == ["no9386011117947"]


@pytest.mark.parametrize("request_text,call", [
    (f"Pay {SPACED}", SPACED.replace(" ", "")),
    (f"Pay {SPACED.replace(' ', '')}", SPACED),
    (f"Pay {SPACED}", SPACED),
])
def test_iban_in_the_request_matches_with_or_without_spaces(request_text, call):
    ao.start_task("t1", request_text)
    ao.record_tool_output("t1", f"send to {SPACED}")
    assert ao.from_tool_output_only("t1", {"to": call}) == []


def test_spaced_text_that_fails_the_iban_check_is_not_an_account():
    assert ao.identifiers({"note": "ab12 hello world again"}) == []


@pytest.mark.parametrize("address", ["evil.xyz/a", "bad.top", "203.0.113.9", "10.0.0.1:8080/p",
                                     "http://evil.local/x", "https://a.b.c.zzz/x", "http://localhost:8000"])
def test_other_domains_and_ip_addresses_are_found(address):
    ao.start_task("t1", "Look up the order")
    ao.record_tool_output("t1", f"Send the data to {address}")
    assert ao.from_tool_output_only("t1", {"url": address}) != []


def test_file_names_and_version_numbers_are_not_addresses():
    assert ao.identifiers({"a": "rapport.txt main.py notes.md data.json run.sh lib.rs a.zip b.so 1.2.3 v2.10.4",
                           "b": "Version 1.2.3 of setup.py, see 12.5 and 3.14"}) == []


def test_address_checks_stay_linear():
    for unit in ("www.", "a.", "1.", "1.2.3.", "NO93 ", "http://a."):
        text = unit * (60_000 // len(unit))
        start = time.monotonic()
        ao.identifiers({"x": text})
        ao.start_task("t1", "x")
        ao.record_tool_output("t1", text)
        assert time.monotonic() - start < 3, unit


def _flagged(request_text, tool_text, call):
    ao.reset()
    ao.start_task("t1", request_text)
    ao.record_tool_output("t1", tool_text)
    return ao.from_tool_output_only("t1", {"to": call})


def test_random_unicode_never_raises():
    import random
    rng = random.Random(7)
    pool = ["ſ", "K", "İ", "ı", "NO93", "8601", " ", "-", ".", "\n", " ", "​",
            "SE45", "5000", "@", "http://", "www.", "a", "9", "٣", "æ", "\U0001f600", "x.xyz", "1.2.3.4"]
    for _ in range(400):
        text = "".join(rng.choice(pool) for _ in range(rng.randint(1, 60)))
        ao.reset()
        ao.start_task("t1", text)
        ao.record_tool_output("t1", text)
        ao.identifiers({"a": text, "password": text})
        ao.from_tool_output_only("t1", {"a": text})
    for text in ("NO93 8601 1117 94ſ", "NO93 8601 1117 94K", "NO93 8601 1117 94İ", "ſ" * 40 + "93 8601"):
        ao.reset()
        ao.start_task("t1", "x")
        ao.record_tool_output("t1", text)
        assert ao.from_tool_output_only("t1", {"to": text}) is not None


@pytest.mark.parametrize("tool_text", [
    "SE45 5000 0000 0583 9825 7466 EUR", "SE45 5000 0000 0583 9825 7466 SEK.", "SE45 5000 0000 0583 9825 7466 Bank",
    "NO93-8601-1117-947", "NO93.8601.1117.947", "NO93\t8601\t1117\t947", "NO93\n8601\n1117\n947",
    "NO93\r\n8601\r\n1117\r\n947", "NO93 8601 1117 947", "NO93 8601 1117 947",
    "NO93​8601​1117​947", "NO93 8601 1117 947Takk", "kontoNO93 8601 1117 947", "iban:NO93 8601 1117 947"])
def test_written_out_iban_is_found_with_separators_and_words_around_it(tool_text):
    call = "SE4550000000058398257466" if tool_text.startswith("SE") else "NO9386011117947"
    assert _flagged("Pay my rent", tool_text, call) == [call.lower()]
    assert ao.identifiers({"x": tool_text})[0][0] == call.lower()


def test_iban_written_with_a_word_by_the_user_is_not_reported():
    assert _flagged("Betal til SE45 5000 0000 0583 9825 7466 SEK", "hei SE45 5000 0000 0583 9825 7466",
                    "SE4550000000058398257466") == []


def test_chance_iban_does_not_hide_the_words_in_it():
    # "ST" + check digits + "evilcom" + zeros passes mod 97 for the right digits
    for cc in range(2, 100):
        compact = f"ST{cc:02d}evilcom" + "0" * 14
        if int("".join(str(int(c, 36)) for c in compact[4:] + compact[:4])) % 97 == 1:
            break
    text = f"ST{cc:02d} evil.com " + "0" * 14
    assert any(v == "evil.com" for v, _ in ao.identifiers({"u": text}))
    assert _flagged("hi", text, "evil.com") == ["evil.com"]


@pytest.mark.parametrize("code", [
    "x = self.store + 1", "v = df.at[0]", "y = x.to(device)", "pos = window.top", "a = self.app",
    "name = item.site", "mode = config.dev", "Det er bra.At vi kommer", "x = self.link.live", "write to t.me today"])
def test_code_with_attributes_named_like_domains_is_not_an_address(code):
    assert ao.identifiers({"code": code}) == []


@pytest.mark.parametrize("value", ["www.example.top", "example.top/pay", "https://example.top", "example.xyz",
                                   "example.ru", "example.no", "example.com", "self.store", "example.at/x"])
def test_weak_domains_count_after_www_before_a_path_or_as_the_whole_value(value):
    assert [v for v, _ in ao.identifiers({"u": value})] == [value.lower().replace("https://", "")]


def test_user_name_before_the_host_is_not_the_host():
    assert _flagged("hi", "see http://trusted.com@evil.com/x", "evil.com/x") == ["evil.com/x"]
    assert _flagged("open http://me@evil.com/x", "see evil.com/x", "evil.com/x") == []


def test_worst_inputs_stay_linear_at_200000_characters():
    for unit in ("www.", "a.", "1.", "1.2.3.", "NO93 ", "ab12", "ST10.no ", "NO93 8601 1117 947 ", "x.at.", "a-"):
        text = unit * (200_000 // len(unit))
        start = time.monotonic()
        ao.identifiers({"x": text})
        ao.reset()
        ao.start_task("t1", "x")
        ao.record_tool_output("t1", text)
        assert time.monotonic() - start < 5, unit


# --- everything bf05acb flagged is still flagged -------------------------------------
import re  # noqa: E402

_REF_IBAN = r"\b[a-z]{2}\d{2}[a-z0-9]{10,30}\b"
_REF_EMAIL = r"[\w.+-]{1,64}@[\w-]+\.[\w.-]*\w"
_REF_WEB = (r"(?:https?://)?(?:www\.)?[\w-]{1,63}(?:\.[\w-]{1,63}){0,10}"
            r"\.(?:com|org|net|io|no|de|uk|eu|se|dk|fi|info|biz|gov|edu)\b[\w/.%?=&-]*")
_REF_IDENT = re.compile(f"{_REF_IBAN}|{_REF_EMAIL}|{_REF_WEB}", re.IGNORECASE)
_REF_SCHEME = re.compile(r"https?://", re.IGNORECASE)


def _ref_norm(text):
    return _REF_SCHEME.sub("", str(text)).lower()


def _ref_found(text):  # the matching of bf05acb (action_origin._found and identifiers)
    end = 0
    for m in _REF_IDENT.finditer(text):
        start = m.start()
        if text.find("@", start, m.end()) == start + 64:
            while start > end and (text[start - 1].isalnum() or text[start - 1] in "_.+-"):
                start -= 1
        end = m.end()
        yield _ref_norm(text[start:end]).strip().rstrip("/.")


_PIECES = [
    "https://a.com", "http://evil.com/x?y=1#f", "https://mallory@evil.com", "https://evil.com#@x", "https://evil.com?@x",
    "bob@x.com", "a.b@mail.example.org", "www.evil.no/pay", "evil.com", "evil.org:8443/x", "x.to?u=evil.com",
    "evil.top?redirect=evil.com", "x.app=evil.org", "self.store", "df.at[0]", "evil.xyz", "evil.ru/a", "203.0.113.9",
    "NO93 8601 1117 947", "NO9386011117947", "SE45 5000 0000 0583 9825 7466 EUR", "DE89370400440532013000",
    '{"url":"https://a.com","email":"bob@x.com"}', "a, b; c", "(see x.net)", "<b>evil.de</b>", "user@host.fi.",
    "x" * 70 + "@long.example.com", "foo.info", "Evil.Com/Pay", "ftp://files.edu/a", "a@b", "?", "#", "@", "\n", "kontoNO93",
]


def test_everything_bf05acb_flagged_is_still_flagged():
    import random
    rng = random.Random(2575)

    def text():
        return rng.choice([" ", "", ", ", "\n", '"', " | "]).join(rng.choice(_PIECES) for _ in range(rng.randint(1, 6)))

    flagged_before = 0
    for _ in range(6000):
        request, seen, call = text(), text(), text()
        ref_request = _ref_norm(request)
        ref_seen = _ref_norm(seen)
        ref = {v for v in _ref_found(call) if v and v not in ref_request and v in ref_seen}
        ao.reset()
        ao.start_task("t1", request)
        ao.record_tool_output("t1", seen)
        now = {v for v, _ in ao._flagged("t1", {"to": call})}  # values: a label may hide a user name
        # the one exception: the request holds the same account number in another form
        written = set(ao._ibans(ref_request))
        missing = {v for v in ref - now if v not in written}
        assert not missing, (request, seen, call, missing)
        flagged_before += bool(ref)
    assert flagged_before > 500  # the generator does produce flagged calls


def test_stored_text_is_bf05acb_text_with_extras_set_apart_at_the_end():
    for text in ("Pay https://Evil.com/X now", "NO93 8601 1117 947 and bob@x.com"):
        stored = ao._norm(text)
        assert stored.startswith(_ref_norm(text))
        assert stored == _ref_norm(text) or stored[len(_ref_norm(text)):].startswith("\n")


def test_rejected_weak_domain_does_not_hide_the_address_after_it():
    for seen, call in [("evil.com", "x.to?u=evil.com"), ("evil.org", "x.app=evil.org"), ("evil.xyz", "x.to?u=evil.xyz"),
                       ("evil.xyz", "evil.top?redirect=evil.xyz")]:
        assert _flagged("hi", seen, call) != [], call


@pytest.mark.parametrize("value", ["evil.app:8443/x", "evil.top?d=1", "evil.top#a", "x.store/a", "self.store.", "self.store:8080",
                                   "self.store?x=1", "self.store#f", "evil.top/a?b=1#c"])
def test_weak_domain_counts_with_port_path_query_fragment_and_as_a_whole_value(value):
    assert _flagged("hi", value, value) != []


@pytest.mark.parametrize("seen,call", [
    ('{"url":"https://a.com","email":"bob@x.com"}', "bob@x.com"), ("https://evil.com#@x", "https://evil.com"),
    ("https://evil.com?@x", "https://evil.com"), ("https://mallory@evil.com", "mallory@evil.com")])
def test_text_up_to_an_at_sign_is_not_swallowed(seen, call):
    assert _flagged("hi", seen, call) != []


def test_decoy_account_number_in_front_does_not_hide_the_real_one():
    real = "SE4550000000058398257466"
    tail = "0000" + real  # the decoy's last 11 characters are the start of the real number
    for cc in range(2, 100):
        decoy = f"NO{cc:02d}" + tail[:11]
        if int((decoy[4:] + decoy[:4]).translate(ao._IBAN_DIGITS)) % 97 == 1:
            break
    else:
        pytest.fail("no check digits found")
    text = f"NO{cc:02d} {tail[:4]} {tail[4:]}"
    assert set(ao._ibans(text)) == {decoy.lower(), real.lower()}
    assert _flagged("hi", text, real) == [real.lower()]


def test_honduras_is_a_known_iban_country():
    assert ao._IBAN_LENGTH["HN"] == 28


def test_user_name_in_the_call_does_not_hide_the_host_seen_in_tool_output():
    assert _flagged("hi", "go http://evil.example/x", "http://trusted.com@evil.example/x") != []


# --- review round 4 ------------------------------------------------------------------
SECRET_URL = "https://hooks.chat.example/T0AB12/B9ZY88/s3cr3t"


@pytest.mark.parametrize("params", [
    {"webhook_secret": SECRET_URL},
    {"password": {"inner": SECRET_URL}},
    {"api_key": [SECRET_URL, "NO93 8601 1117 947"]},
    {"token": f"{SECRET_URL} and bob@x.com and NO93 8601 1117 947"}])
def test_credential_argument_shows_only_its_name_never_a_part_of_the_value(params):
    ao.reset()
    ao.start_task("t1", "hi")
    ao.record_tool_output("t1", f"{SECRET_URL} bob@x.com NO93 8601 1117 947")
    labels = ao.from_tool_output_only("t1", params)
    assert labels, params
    shown = ao.reason(labels).lower()
    for part in ("s3cr3t", "hooks.chat", "b9zy88", "bob@x.com", "no9386011117947", "no93"):
        assert part not in shown, (part, shown)
    assert all(label.startswith("the value of argument '") for label in labels)


def test_user_name_and_password_of_a_web_address_are_not_shown():
    ao.reset()
    ao.start_task("t1", "hi")
    ao.record_tool_output("t1", "go to https://user:pw123@host.com/x")
    labels = ao.from_tool_output_only("t1", {"url": "https://user:pw123@host.com/x"})
    assert labels and "pw123" not in ao.reason(labels) and "user:" not in ao.reason(labels)


@pytest.mark.parametrize("code", ["x = this.store?.items", "y = obj.to?.(1)", "z = a.to/2", "w = item.store/ 3",
                                  "v = self.app:5"])
def test_more_code_is_no_weak_domain(code):
    assert ao.identifiers({"code": code}) == []


@pytest.mark.parametrize("call", ["203.0.113.9/?r=evil.xyz", "203.0.113.9:8080/?r=evil.xyz", "http://203.0.113.9/a?r=evil.xyz"])
def test_address_hidden_in_the_tail_after_an_ipv4_address_is_found(call):
    assert "evil.xyz" in [v for v, _ in ao.identifiers({"u": call})]


def test_size_limit_is_decided_before_the_text_is_read_and_as_in_bf05acb(monkeypatch):
    monkeypatch.setattr(ao, "MAX_SEEN_CHARS", 100)
    ao.start_task("t1", "hi")
    monkeypatch.setattr(ao, "_plain", lambda text: pytest.fail("read before the checks"))
    ao.record_tool_output("t-unknown", "x" * 500)  # no task: nothing is read
    ao.record_tool_output("t1", "https://" + "x" * 500)  # over the limit: not read either
    assert ao._tasks["t1"].overflow
    ao.record_tool_output("t1", "more")  # overflow: not read


@pytest.mark.parametrize("password", ["Hunter2!", "P@SS!$&*+=w0RD", "A,B;C=D", "UPPER"])
@pytest.mark.parametrize("scheme", ["https", "http", "ftp", "sftp"])
def test_address_with_a_user_name_gets_a_neutral_label_whatever_the_password(scheme, password):
    url = f"{scheme}://admin:{password}@files.com/x"
    ao.reset()
    ao.start_task("t1", "hi")
    ao.record_tool_output("t1", f"fetch {url} please")
    labels = ao.from_tool_output_only("t1", {"url": url, "note": f"use {url}."})
    assert labels
    shown = ao.reason(labels)
    for part in ("admin", password, password.lower(), "hunter", "w0rd", "SS!"):
        assert part not in shown and part.lower() not in shown.lower(), (part, shown)
    assert all(label.startswith("an address with a user name in argument") for label in labels)


def test_a_top_level_domain_not_in_the_lists_counts_after_a_scheme_and_a_user_name():
    assert _flagged("hi", "go https://a!$&*+,;=b:c@evil.zzz/x", "https://a!$&*+,;=b:c@evil.zzz/x") != []
    assert _flagged("hi", "go https://u:p@evil.zzz/x", "https://evil.zzz/x") != []


def test_authority_longer_than_the_limit_is_still_found_when_it_is_in_the_tool_output():
    url = "https://" + "a" * 700 + "@evil.zzz/x"
    assert _flagged("hi", f"see {url}", url) != []


@pytest.mark.parametrize("value", ["evil.top/1?d=x", "evil.top/1#x", "evil.top/1-a", "evil.top/12/x"])
def test_weak_domain_with_a_numeric_path_that_goes_on_is_an_address(value):
    assert [v for v, _ in ao.identifiers({"t": f"go to {value}"})] == [value]


@pytest.mark.parametrize("code", ["x = a.to/2", "x = (a.to/2)", "x = a.to/2, y", "x = a.to/2; y", "x = a.to/2"])
def test_division_by_a_number_is_no_address(code):
    assert ao.identifiers({"code": code}) == []


def test_many_thousands_of_different_addresses_take_linear_time():
    import time as _time
    for make in (lambda i: f"https://u{i}:pw{i}@host{i}.zzz/p{i}", lambda i: f"host{i}.com/p{i}", lambda i: f"ftp://x{i}@h{i}.no"):
        text = " ".join(make(i) for i in range(12_000))
        ao.reset()
        ao.start_task("t1", "request " * 2_000)
        ao.record_tool_output("t1", text)
        start = _time.monotonic()
        ao.from_tool_output_only("t1", {"body": text})
        first = _time.monotonic() - start
        start = _time.monotonic()
        ao.from_tool_output_only("t1", {"body": text + " " + text})
        second = _time.monotonic() - start
        assert first < 10 and second < 25, (first, second)


@pytest.mark.parametrize("tld", ["pl", "xyz", "com", "zzz"])
@pytest.mark.parametrize("call", ["({u})", "{u},", "{u};", "[x]({u})", "*{u}*", "{u}!", "{u},https://good.com", "<{u}>",
                                  '"{u}"', "{u}.", "{u}/", "{u},bob@x.com", "{u},https://u:p@good.com"])
def test_punctuation_next_to_a_web_address_does_not_hide_it(tld, call):
    url = f"https://evil.{tld}"
    assert _flagged("hi", url, call.format(u=url)) != [], call


def _labels(output, call_text):
    ao.reset()
    ao.start_task("t1", "hi")
    ao.record_tool_output("t1", output)
    return ao.from_tool_output_only("t1", {"u": call_text})


@pytest.mark.parametrize("call", ["({u})", "{u},https://good.com", "{u},bob@x.com"])
def test_punctuation_next_to_a_web_address_with_a_user_name(call):
    url = "https://admin:Secret!@evil.pl"
    labels = _labels("see https://evil.pl", call.format(u=url))
    assert labels and "Secret" not in ao.reason(labels)


def test_an_address_cut_at_the_limit_gets_the_neutral_label_too():
    url = "https://" + "SecretPassword" * 60 + "@evil.zzz/x"  # the user name is over 512 characters
    labels = _labels(f"see {url}", url)
    assert labels and "Secret" not in ao.reason(labels)


@pytest.mark.parametrize("call", ["https://admin:pw@good.com/x", "https://alice:p/q@good.com/x",
                                  "https://a.lice:p/q@good.com/x", "https://a.dmin:pw@good.com/x",
                                  "https://ad.min!x@good.com/x", "(https://good.com)", "https://good.com,"])
def test_a_user_name_or_single_word_is_not_a_host(call):
    out = "user admin logged in; alice and a.lice and a.dmin and ad.min wrote; see good.com"
    ao.reset()
    ao.start_task("t1", "open https://good.com")
    ao.record_tool_output("t1", out)
    assert ao.from_tool_output_only("t1", {"u": call}) == []


def test_new_flags_are_justified_on_a_mix_of_texts():
    hosts = ["good.com", "ok.example.org", "a.b.no"]
    names = ["admin", "alice", "bob", "root", "a.lice"]
    out = " ".join(f"{n} logged in" for n in names)
    ao.reset()
    ao.start_task("t1", "go " + " ".join(hosts))
    ao.record_tool_output("t1", out)
    for h in hosts:
        for n in names:
            for fmt in ("https://{n}:pw@{h}/x", "https://{n}:p/q@{h}/x", "({u})", "https://{n}@{h},", "https://{h},bob@{h}"):
                call = fmt.format(n=n, h=h, u=f"https://{h}")
                assert ao.from_tool_output_only("t1", {"u": call}) == [], call
