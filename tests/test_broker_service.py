from __future__ import annotations

import os

import pytest

import paca.broker_service as broker_service
from paca.broker_service import (
    BrokerServiceError,
    load_broker_server,
    main,
)
from paca.unix_broker import PeerBinding, UnixDomainBrokerServer


class FakeEntryPoint:
    def __init__(self, name: str, factory: object) -> None:
        self.name = name
        self._factory = factory

    def load(self):
        return self._factory


def make_server(tmp_path) -> UnixDomainBrokerServer:
    uid = os.getuid()
    binding = PeerBinding(
        uid=uid,
        issuer="test-issuer",
        key_id="test-key",
        audience="test-audience",
        principal_id="test-principal",
        workload_id="test-workload",
        tenant_id="test-tenant",
        task_id="test-task",
        purpose="test-purpose",
    )
    return UnixDomainBrokerServer(
        str(tmp_path / "broker.sock"),
        peer_bindings={uid: binding},
        dispatcher=lambda message, session: {"accepted": True},
    )


def install_factories(monkeypatch, *factories):
    monkeypatch.setattr(
        broker_service,
        "entry_points",
        lambda *, group: list(factories),
    )


def test_loads_exactly_one_installed_broker_factory(tmp_path, monkeypatch):
    server = make_server(tmp_path)
    install_factories(
        monkeypatch,
        FakeEntryPoint("test-broker", lambda: server),
    )
    try:
        assert load_broker_server("test-broker") is server
    finally:
        server.server_close()


def test_rejects_missing_or_ambiguous_factory(tmp_path, monkeypatch):
    server = make_server(tmp_path)
    try:
        install_factories(monkeypatch)
        with pytest.raises(BrokerServiceError):
            load_broker_server("missing")
        install_factories(
            monkeypatch,
            FakeEntryPoint("duplicate", lambda: server),
            FakeEntryPoint("duplicate", lambda: server),
        )
        with pytest.raises(BrokerServiceError):
            load_broker_server("duplicate")
    finally:
        server.server_close()


@pytest.mark.parametrize("factory_name", ["", "../broker", "bad name", "x" * 129])
def test_rejects_invalid_factory_name(factory_name, monkeypatch):
    install_factories(monkeypatch)
    with pytest.raises(BrokerServiceError):
        load_broker_server(factory_name)


def test_rejects_non_callable_entrypoint(tmp_path, monkeypatch):
    server = make_server(tmp_path)
    try:
        install_factories(
            monkeypatch,
            FakeEntryPoint("not-callable", object()),
        )
        with pytest.raises(BrokerServiceError):
            load_broker_server("not-callable")
    finally:
        server.server_close()


def test_rejects_factory_that_does_not_return_broker_server(monkeypatch):
    install_factories(
        monkeypatch,
        FakeEntryPoint("wrong-type", lambda: object()),
    )
    with pytest.raises(BrokerServiceError):
        load_broker_server("wrong-type")


def test_hides_factory_exception_details(monkeypatch):
    def broken_factory():
        raise RuntimeError("sensitive deployment detail")

    install_factories(
        monkeypatch,
        FakeEntryPoint("broken", broken_factory),
    )
    with pytest.raises(BrokerServiceError) as exc_info:
        load_broker_server("broken")
    assert "sensitive deployment detail" not in str(exc_info.value)


def test_main_closes_socket_on_graceful_interrupt(tmp_path, monkeypatch):
    server = make_server(tmp_path)
    socket_path = tmp_path / "broker.sock"

    def interrupt():
        raise KeyboardInterrupt

    monkeypatch.setattr(server, "serve_forever", interrupt)
    install_factories(
        monkeypatch,
        FakeEntryPoint("test-broker", lambda: server),
    )

    assert main(["--factory", "test-broker"]) == 0
    assert not socket_path.exists()


def test_main_closes_socket_and_returns_error_on_server_failure(
    tmp_path, monkeypatch, capsys
):
    server = make_server(tmp_path)
    socket_path = tmp_path / "broker.sock"

    def fail():
        raise RuntimeError("sensitive server detail")

    monkeypatch.setattr(server, "serve_forever", fail)
    install_factories(
        monkeypatch,
        FakeEntryPoint("test-broker", lambda: server),
    )

    assert main(["--factory", "test-broker"]) == 1
    assert not socket_path.exists()
    assert "sensitive server detail" not in capsys.readouterr().err
