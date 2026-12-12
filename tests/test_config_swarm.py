from sastrike.config import load_config


def test_swarm_max_parallel_default():
    cfg, _, _ = load_config()
    assert cfg.swarm_max_parallel == 5


def test_swarm_max_parallel_is_clamped_to_1_through_5_with_a_warning(capsys, caplog):
    import logging

    from sastrike.config import SastrikeConfig

    caplog.set_level(logging.WARNING)
    for configured, used in [(10, 5), (6, 5), (0, 1), (-3, 1), (5, 5), (1, 1), (3, 3)]:
        cfg = SastrikeConfig.model_validate({**_minimal_cfg(), "swarm_max_parallel": configured})
        assert cfg.swarm_max_parallel == used
    out = capsys.readouterr()
    assert "config.swarm_max_parallel_clamped" in out.out + out.err + caplog.text


def test_swarm_max_parallel_rejects_non_numbers():
    import pytest
    from pydantic import ValidationError

    from sastrike.config import SastrikeConfig

    with pytest.raises(ValidationError):
        SastrikeConfig.model_validate({**_minimal_cfg(), "swarm_max_parallel": "many"})


def _minimal_cfg():
    # The simplest valid SastrikeConfig dict for the bounds test.
    cfg, _, _ = load_config()
    return cfg.model_dump()
