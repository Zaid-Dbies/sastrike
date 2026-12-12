from pathlib import Path

from sastrike.research.schemas import Suggestion, Topic
from sastrike.research.store import ResearchStore, content_hash


def test_topics_add_idempotent_remove(tmp_path: Path) -> None:
    s = ResearchStore.open(tmp_path / "g.sqlite")
    s.add_topic(Topic(name="laravel/framework", kind="package", ecosystem="Packagist", version="13.17"))
    s.add_topic(Topic(name="laravel/framework", kind="package", ecosystem="Packagist", version="13.17"))
    s.add_topic(Topic(name="file upload attacks", kind="custom"))
    assert [t.name for t in s.topics()] == ["file upload attacks", "laravel/framework"]
    assert s.remove_topic("file upload attacks") == 1 and len(s.topics()) == 1
    s.close()


def test_suggestions_status_and_rejection_memory(tmp_path: Path) -> None:
    s = ResearchStore.open(tmp_path / "g.sqlite")
    h = content_hash("rule", "rules:\n  - id: x")
    s.save_suggestions("r1", [Suggestion(id="r1:1", kind="rule", title="t", content="rules:\n  - id: x", reason="r",
                                         sources=["https://osv.dev/x"], content_hash=h, validated=True)])
    assert [x.id for x in s.suggestions("new")] == ["r1:1"]
    assert s.set_status("r1:1", "rejected") and s.is_rejected(h)
    assert s.suggestions("new") == [] and not s.set_status("nope", "approved")
    s.close()


def test_content_hash_ignores_whitespace() -> None:
    assert content_hash("rule", "a  b\nc") == content_hash("rule", "a b c")
    assert content_hash("rule", "a") != content_hash("prompt", "a")


def test_add_topic_suggested_never_overwrites_user_row(tmp_path: Path) -> None:
    s = ResearchStore.open(tmp_path / "g.sqlite")
    s.add_topic(Topic(name="django", kind="package", ecosystem="PyPI", version="5.0", source="user"))
    s.add_topic(Topic(name="django", kind="package", ecosystem="PyPI", version="4.2", source="suggested"))
    [t] = s.topics()
    assert (t.version, t.source) == ("5.0", "user")
    s.close()


def test_add_topic_never_replaces_known_version_with_none(tmp_path: Path) -> None:
    s = ResearchStore.open(tmp_path / "g.sqlite")
    s.add_topic(Topic(name="react", kind="package", ecosystem="npm", version="18.2.0", source="suggested"))
    s.add_topic(Topic(name="react", kind="package", ecosystem="npm", version=None, source="suggested"))
    assert s.topics()[0].version == "18.2.0"
    s.add_topic(Topic(name="react", kind="package", ecosystem="npm", version=None, source="user"))
    [t] = s.topics()
    assert (t.version, t.source) == ("18.2.0", "user")
    s.add_topic(Topic(name="react", kind="package", ecosystem="npm", version="19.0.0", source="user"))
    assert s.topics()[0].version == "19.0.0"  # the user can still update their own topic
    s.close()
