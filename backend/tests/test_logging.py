import io
import json
import logging

from app.core.logging import JsonFormatter, request_id_var


def _capture() -> tuple[logging.Logger, io.StringIO]:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    logger = logging.getLogger("test.capture")
    logger.handlers[:] = [handler]
    logger.propagate = False
    logger.setLevel(logging.DEBUG)
    return logger, stream


def test_log_lines_are_json_with_request_id() -> None:
    logger, stream = _capture()
    token = request_id_var.set("req-12345678")
    try:
        logger.info("hello %s", "world", extra={"tenant": "t1"})
    finally:
        request_id_var.reset(token)
    entry = json.loads(stream.getvalue())
    assert entry["msg"] == "hello world"
    assert entry["level"] == "INFO"
    assert entry["request_id"] == "req-12345678"
    assert entry["tenant"] == "t1"


def test_secrets_are_redacted_in_logs() -> None:
    logger, stream = _capture()
    logger.info(
        "calling graph with Bearer eyJabcdefgh.eyJabcdefgh.sig and password=hunter2",
        extra={"client_secret": "very-secret", "headers": {"Authorization": "Bearer tok"}},
    )
    try:
        raise ValueError("db url postgresql://app:hunter3@db/x")
    except ValueError:
        logger.exception("failed")
    output = stream.getvalue()
    for leaked in ("eyJabcdefgh.eyJabcdefgh.sig", "hunter2", "hunter3", "very-secret", 'tok"'):
        assert leaked not in output
    assert "[REDACTED]" in output
