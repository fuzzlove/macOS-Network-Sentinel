from __future__ import annotations

from network_sentinel.detection.rules import is_external
from network_sentinel.storage.models import Connection, Listener


def _listener_exposure_key(listener: Listener) -> tuple:
    return (listener.process, listener.pid, listener.protocol, listener.port)


def _connection_change_key(connection: Connection) -> tuple:
    return (connection.process, connection.pid, connection.protocol, connection.remote_address, connection.remote_port)


def compare_baseline(
    current_connections: list[Connection],
    current_listeners: list[Listener],
    baseline_connections: list[Connection],
    baseline_listeners: list[Listener],
) -> dict:
    baseline_connection_keys = {item.key() for item in baseline_connections}
    baseline_listener_keys = {item.key() for item in baseline_listeners}
    current_connection_keys = {item.key() for item in current_connections}
    current_listener_keys = {item.key() for item in current_listeners}
    baseline_connection_by_destination = {_connection_change_key(item): item for item in baseline_connections}

    new_connections = [item.to_dict() for item in current_connections if item.key() not in baseline_connection_keys]
    removed_connections = [item.to_dict() for item in baseline_connections if item.key() not in current_connection_keys]
    new_listeners = [item.to_dict() for item in current_listeners if item.key() not in baseline_listener_keys]
    removed_listeners = [item.to_dict() for item in baseline_listeners if item.key() not in current_listener_keys]
    changed_connections = []
    for connection in current_connections:
        baseline = baseline_connection_by_destination.get(_connection_change_key(connection))
        if baseline and (baseline.local_address != connection.local_address or baseline.local_port != connection.local_port or baseline.state != connection.state):
            changed_connections.append({
                "process": connection.process,
                "pid": connection.pid,
                "protocol": connection.protocol,
                "remote_address": connection.remote_address,
                "remote_port": connection.remote_port,
                "previous_local_address": baseline.local_address,
                "current_local_address": connection.local_address,
                "previous_local_port": baseline.local_port,
                "current_local_port": connection.local_port,
                "previous_state": baseline.state,
                "current_state": connection.state,
            })
    baseline_listener_by_exposure = {_listener_exposure_key(item): item for item in baseline_listeners}
    changed_listeners = []
    for listener in current_listeners:
        baseline = baseline_listener_by_exposure.get(_listener_exposure_key(listener))
        if baseline and baseline.local_address != listener.local_address:
            changed_listeners.append({
                "process": listener.process,
                "pid": listener.pid,
                "protocol": listener.protocol,
                "port": listener.port,
                "previous_local_address": baseline.local_address,
                "current_local_address": listener.local_address,
                "previous_exposure": baseline.exposure,
                "current_exposure": listener.exposure,
            })
    new_external_connections = [item for item in new_connections if is_external(item.get("remote_address", ""))]

    return {
        "new_connections": new_connections,
        "removed_connections": removed_connections,
        "changed_connections": changed_connections,
        "new_listeners": new_listeners,
        "removed_listeners": removed_listeners,
        "changed_listeners": changed_listeners,
        "new_external_connections": new_external_connections,
        "new_external_processes": sorted({item.get("process", "") for item in new_external_connections if item.get("process")}),
    }
