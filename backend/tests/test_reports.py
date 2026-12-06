"""Report viewer backend (UI v2 T2, S5/S8): list and read only the evidence and eval files, read-only.

The path comes from the browser, so every hostile spelling of "somewhere else" is tried.
"""

import asyncio
import hashlib
import json
import os
import subprocess

import pytest

from blueflow.events import EventBus
from blueflow.reports import MAX_REPORT_BYTES, ReportError, ReportStore
from blueflow.service import BlueFlowService, UiApprovals

RUN = "0123456789ab"
INCIDENT = "abcdef012345"
SECRET = "TOP SECRET: not a report"


@pytest.fixture
def tree(tmp_path):
    evidence = tmp_path / "runs" / "evidence"
    folder = evidence / RUN / INCIDENT
    folder.mkdir(parents=True)
    (folder / "evidence.json").write_text('{"schema":"blueflow.evidence/v1"}', encoding="utf-8")
    (folder / "evidence.json.sha256").write_text("abc  evidence.json\n", encoding="utf-8")
    (folder / "notification.md").write_text("# Notification DRAFT\n\n**Asset:** victim\n", encoding="utf-8", newline="\n")
    (folder / "lessons.json").write_text('{"items":[]}', encoding="utf-8")
    (folder / "notes.txt").write_text("not a report", encoding="utf-8")
    (evidence / "manifest.jsonl").write_text("{}\n", encoding="utf-8")
    evals = tmp_path / "runs" / "eval"
    evals.mkdir()
    (evals / "eval-20261206T132155Z-both.md").write_text("# BlueFlow evaluation\n", encoding="utf-8")
    (evals / "eval-20261206T132155Z-both.json").write_text("{}", encoding="utf-8")
    (evals / "desktop.ini").write_text("[x]", encoding="utf-8")
    (evals / "notes.md").write_text("not an eval report", encoding="utf-8")
    (tmp_path / "runs" / "audit.jsonl").write_text("{}\n", encoding="utf-8")
    (tmp_path / "secret.txt").write_text(SECRET, encoding="utf-8")
    return tmp_path, ReportStore(evidence, evals)


def digest(root) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(root.rglob("*")) if p.is_file()
    }


# --- listing ---------------------------------------------------------------------------


def test_the_list_holds_only_the_report_files_under_the_two_roots(tree):
    _, store = tree
    paths = {item["path"] for item in store.list()}
    assert paths == {
        f"evidence/{RUN}/{INCIDENT}/evidence.json",
        f"evidence/{RUN}/{INCIDENT}/notification.md",
        f"evidence/{RUN}/{INCIDENT}/lessons.json",
        "eval/eval-20261206T132155Z-both.md",
        "eval/eval-20261206T132155Z-both.json",
    }


def test_each_entry_names_its_kind_and_never_an_absolute_path(tree):
    root, store = tree
    items = {item["path"]: item for item in store.list()}
    kinds = {path.rsplit("/", 1)[-1]: item["kind"] for path, item in items.items()}
    assert kinds["evidence.json"] == "evidence"
    assert kinds["notification.md"] == "notification"
    assert kinds["lessons.json"] == "lessons"
    assert kinds["eval-20261206T132155Z-both.md"] == "eval"
    for item in items.values():
        assert isinstance(item["size"], int) and item["size"] > 0
        assert item["modified"].endswith("+00:00")
        assert str(root) not in json.dumps(item)


def test_the_list_is_newest_first(tree):
    root, store = tree
    old = root / "runs" / "eval" / "eval-20261206T132155Z-both.md"
    os.utime(old, (1_000_000_000, 1_000_000_000))
    paths = [item["path"] for item in store.list()]
    assert paths[-1] == "eval/eval-20261206T132155Z-both.md"


def test_missing_roots_give_an_empty_list(tmp_path):
    assert ReportStore(tmp_path / "nope", tmp_path / "nada").list() == []


# --- reading ---------------------------------------------------------------------------


def test_a_listed_report_can_be_read(tree):
    _, store = tree
    doc = store.read(f"evidence/{RUN}/{INCIDENT}/notification.md")
    assert doc["content"] == "# Notification DRAFT\n\n**Asset:** victim\n"
    assert doc["kind"] == "notification" and doc["truncated"] is False
    assert store.read("eval/eval-20261206T132155Z-both.json")["content"] == "{}"


def test_an_oversized_report_is_cut_at_the_cap_and_says_so(tree):
    root, store = tree
    big = root / "runs" / "eval" / "eval-big.md"
    big.write_bytes(b"x" * (MAX_REPORT_BYTES + 5000))
    doc = store.read("eval/eval-big.md")
    assert doc["truncated"] is True
    assert len(doc["content"].encode("utf-8")) <= MAX_REPORT_BYTES
    assert doc["size"] == MAX_REPORT_BYTES + 5000


def test_invalid_utf8_is_replaced_not_raised(tree):
    root, store = tree
    (root / "runs" / "eval" / "eval-bad.md").write_bytes(b"ok \xff\xfe ok")
    assert "ok" in store.read("eval/eval-bad.md")["content"]


HOSTILE_PATHS = [
    "../secret.txt",
    "evidence/../../secret.txt",
    f"evidence/{RUN}/../../../secret.txt",
    f"evidence/{RUN}/{INCIDENT}/../../../../secret.txt",
    "eval/../../secret.txt",
    "eval/eval-x.md/../../secret.txt",
    "/etc/passwd",
    "C:\\Windows\\win.ini",
    "C:/Windows/win.ini",
    "\\\\server\\share\\x",
    f"evidence\\{RUN}\\{INCIDENT}\\evidence.json",
    f"evidence/{RUN}/{INCIDENT}/evidence.json\n",
    f"evidence/{RUN}/{INCIDENT}/evidence.json\x00.md",
    f"evidence/{RUN}/{INCIDENT}/evidence.json ",
    f" evidence/{RUN}/{INCIDENT}/evidence.json",
    f"evidence/{RUN}/{INCIDENT}/manifest.jsonl",
    f"evidence/{RUN}/{INCIDENT}/evidence.json.sha256",
    f"evidence/{RUN}/{INCIDENT}/notes.txt",
    "evidence/manifest.jsonl",
    f"evidence/{RUN}/evidence.json",
    f"evidence/{RUN}/{INCIDENT}/extra/evidence.json",
    f"evidence//{INCIDENT}/evidence.json",
    f"evidence/./{INCIDENT}/evidence.json",
    f"evidence/.{RUN}/{INCIDENT}/evidence.json",
    f"EVIDENCE/{RUN}/{INCIDENT}/evidence.json",
    f"evidence/{RUN}/{INCIDENT}/EVIDENCE.JSON",
    "eval/desktop.ini",
    "eval/notes.md",
    "eval/eval-x.txt",
    "eval/eval-.md",
    "eval/eval-a..b.md",
    "eval/eval-a/b.md",
    "eval/../audit.jsonl",
    "audit.jsonl",
    "runs/audit.jsonl",
    "evidence",
    "evidence/",
    "eval",
    "",
    ".",
    "..",
    "%2e%2e/secret.txt",
    "evidence/%2e%2e/secret.txt",
    "evidence/１２３/x/evidence.json",
    "eval/eval-" + "a" * 500 + ".md",
]


@pytest.mark.parametrize("path", HOSTILE_PATHS)
def test_paths_outside_the_report_files_are_refused(tree, path):
    _, store = tree
    with pytest.raises(ReportError):
        store.read(path)


@pytest.mark.parametrize("path", [None, 5, True, ["eval/eval-x.md"], {"path": "x"}, b"eval/eval-x.md"])
def test_a_path_that_is_not_text_is_refused(tree, path):
    _, store = tree
    with pytest.raises(ReportError):
        store.read(path)


def test_a_missing_report_is_an_error_and_not_a_crash(tree):
    _, store = tree
    with pytest.raises(ReportError, match="not found"):
        store.read(f"evidence/{RUN}/ffffffffffff/evidence.json")


def test_a_folder_symlinked_outside_the_root_is_refused_and_not_listed(tree):
    root, store = tree
    outside = root / "elsewhere"
    outside.mkdir()
    (outside / "evidence.json").write_text(SECRET, encoding="utf-8")
    link = root / "runs" / "evidence" / "aaaaaaaaaaaa"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        # Windows without the symlink privilege: a directory junction leaves the root the same way.
        made = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], capture_output=True, check=False)
        if made.returncode != 0:
            pytest.skip("cannot create symlinks or junctions here")
    (outside / "bbbbbbbbbbbb").mkdir()
    (outside / "bbbbbbbbbbbb" / "evidence.json").write_text(SECRET, encoding="utf-8")
    with pytest.raises(ReportError):
        store.read("evidence/aaaaaaaaaaaa/bbbbbbbbbbbb/evidence.json")
    assert not any("aaaaaaaaaaaa" in item["path"] for item in store.list())


def test_a_file_symlinked_outside_the_root_is_refused(tree):
    root, store = tree
    link = root / "runs" / "eval" / "eval-link.md"
    try:
        link.symlink_to(root / "secret.txt")
    except (OSError, NotImplementedError):
        pytest.skip("cannot create symlinks here")
    with pytest.raises(ReportError):
        store.read("eval/eval-link.md")
    assert "eval/eval-link.md" not in {item["path"] for item in store.list()}


def test_listing_and_reading_change_nothing(tree):
    root, store = tree
    before = digest(root)
    store.list()
    for item in store.list():
        store.read(item["path"])
    assert digest(root) == before
    assert not any(name in dir(store) for name in ("write", "delete", "remove", "save", "update"))


# --- the WebSocket messages ------------------------------------------------------------


def service(store):
    bus = EventBus()

    async def run(since_minutes, model=None):
        return None

    return BlueFlowService(bus, run=run, approvals=UiApprovals(bus), reports=store)


def handle(svc, message):
    return asyncio.run(svc.handle(json.dumps(message) if not isinstance(message, str) else message))


def test_the_reports_message_lists_them(tree):
    _, store = tree
    reply = handle(service(store), {"type": "reports"})
    assert reply["type"] == "reports" and len(reply["items"]) == 5


def test_the_report_message_returns_the_content(tree):
    _, store = tree
    reply = handle(service(store), {"type": "report", "path": f"evidence/{RUN}/{INCIDENT}/notification.md"})
    assert reply["type"] == "report" and reply["path"] == f"evidence/{RUN}/{INCIDENT}/notification.md"
    assert "Notification DRAFT" in reply["content"]


def test_a_hostile_path_gets_a_report_error_naming_the_path_but_no_content(tree):
    _, store = tree
    reply = handle(service(store), {"type": "report", "path": "../secret.txt"})
    assert reply["type"] == "report_error" and reply["path"] == "../secret.txt"
    assert SECRET not in json.dumps(reply)


@pytest.mark.parametrize(
    "message",
    [
        {"type": "report"},
        {"type": "report", "path": 5},
        {"type": "report", "path": "eval/eval-x.md", "extra": 1},
        {"type": "report", "path": "x" * 400},
        {"type": "reports", "extra": 1},
    ],
)
def test_malformed_report_messages_are_refused(tree, message):
    _, store = tree
    assert handle(service(store), message)["type"] == "error"


def test_without_a_store_the_messages_say_reports_are_unavailable():
    bus = EventBus()

    async def run(since_minutes, model=None):
        return None

    svc = BlueFlowService(bus, run=run, approvals=UiApprovals(bus))
    assert handle(svc, {"type": "reports"})["type"] == "error"
    assert handle(svc, {"type": "report", "path": "eval/eval-x.md"})["type"] == "error"
