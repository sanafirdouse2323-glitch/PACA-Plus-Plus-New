# Separate local broker process (Linux)

**Status:** implemented transport adapter and tests; not a production certification.  
**Scope:** PACA-Plus-Plus-New only.

The paca.unix_broker module adds a narrow Unix-domain-socket boundary around the
existing local broker mediators. It is intended for a deployment where the worker
and broker run as different operating-system users and the protected resource state
is accessible only to the broker.

## Process model

- Run the broker under a dedicated OS identity. Keep resource-store access and
  provider credentials in that process.
- Run each worker under a dedicated, unprivileged UID. Do not give the worker direct
  filesystem, database or provider credentials for resources that are meant to be
  protected.
- Put the socket in an existing broker-owned directory owned by the broker UID. Its
  path must contain no symlink components, and the directory must not be group- or
  world-writable.
  Use mode 0600 for one UID or 0660 with a dedicated group. Do not put it in a
  shared writable temporary directory.
- Configure PeerBinding from trusted deployment configuration. The server uses
  Linux SO_PEERCRED to map the connecting UID and optional primary GID to a fixed
  principal, workload, tenant, task and purpose. Unknown identities are rejected.
- Configure the worker UnixDomainBrokerClient with expected_server_uid. The
  client also checks the broker kernel-reported UID before accepting the session.
- Each connection receives a fresh session and channel-binding digest. A connection
  carries one operation only. The existing broker mediator verifies the Ed25519
  operation signature and performs the existing authority, provenance, replay and
  local commit checks.
- Use BrokerMediatorDispatcher to expose only the mediators actually configured.

A deployment must supply the existing read/write mediator instances, trusted
verification key rings, authority registry and provenance callbacks. PeerBinding is
not an identity provider and does not issue cryptographic credentials. It is a
trusted mapping from kernel-authenticated local process credentials to configured
PACA identity fields.

## Supported profile

The transport accepts only read and write. The existing in-process mediators then
narrow those operations further to local logical-file reads and writes. The write
path requires its separately signed commit permit and local registry transaction.
Unsupported operations fail closed.

## Integration-test evidence

PR #88 merged on 2 December 2026 at `8d24070adb7a1d7ecd6b858089e55aa3d85216d1`. The tests `tests/test_broker_mediator.py::test_unix_broker_socket_dispatches_signed_read_to_real_mediator` and `tests/test_broker_write_mediator.py::test_unix_broker_socket_dispatches_signed_write_to_real_mediator` compose the actual Unix-domain client/server, `BrokerMediatorDispatcher` and the real read/write mediators. They exercise fresh server-issued session/channel binding, signed operations, authority/provenance checks and the one-use local commit permit.

These two integration tests run the client and broker under the same OS UID in separate threads. The root-only `broker-uid-isolation` CI job separately exercises one constrained cross-UID fixture; it does not prove general host-level mediation. Exact-head PR #88 CI [46903703352](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46903703352), release validation [46903703400](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46903703400), post-merge CI [46904120225](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46904120225) and post-merge release validation [46904119949](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46904119949) passed.

A packaged paca-broker service runner and a systemd unit example now exist. The runner resolves exactly one installed entry point from the paca.broker.factories group and requires its factory to return a configured UnixDomainBrokerServer. It does not ship a default factory: deployment code must still construct the read/write mediators, trusted key rings, authority/provenance stores, PeerBinding map and socket permissions.

## Security boundary and non-claims

This adapter is not universal complete mediation. It protects only operations that
are sent through this socket. It does not stop a worker from using another resource
client, subprocess, framework tool, raw database connection or direct host path.
The OS/container policy must independently make protected resources inaccessible
to workers except through the broker. This implementation does not configure that
policy.

It is Linux-specific (SO_PEERCRED) and local-host only. It does not provide a remote
network broker, mTLS, service discovery, high availability, multi-primary
consistency, KMS/HSM-backed key custody, automated key rotation, OAuth/OIDC
identity federation, or production secret distribution.

It does not add remote provider mutations or destination-side commit fencing. The
provider connectors remain read-only. No claim is made that every consequential
resource in a host or SaaS tenant is mediated.

The transport session binds the configured worker identity to the local process
credentials and a fresh connection. It does not establish the truth of model-supplied
identity claims. Ed25519 request verification still depends on a correctly managed
trusted key ring. Private-key generation, storage, rotation, revocation and
authenticated distribution remain separate deployment controls.

The current provenance implementation propagates declared lineage and conservatively
downgrades generated content. It cannot infer every latent semantic dependency in
arbitrary model output. This socket transport does not change that limitation.

## Packaged service runner

Install a trusted deployment package that registers a factory entry point:

~~~toml
[project.entry-points."paca.broker.factories"]
acme_paca_broker = "acme_paca_deployment:build_server"
~~~

The factory must construct configured read/write mediators, trusted verification
key rings, authority/provenance stores, PeerBinding entries and a
UnixDomainBrokerServer. The CLI accepts only the installed entry-point name; it
does not import an arbitrary module path supplied on the command line.

Run the service with:

~~~bash
paca-broker --factory acme_paca_broker
~~~

The factory is trusted deployment code. Keep its configuration root-owned or in a
managed secret/configuration service. Do not place private signing keys in source,
pass them to worker processes, or derive peer bindings from agent-controlled data.

The example unit at
[deploy/systemd/paca-broker.service.example](../deploy/systemd/paca-broker.service.example)
runs under a dedicated broker UID and worker group, creates a broker-owned runtime
directory, disables network access and restricts address families to AF_UNIX. It is
a local SQLite/resource-broker example: its PrivateNetwork=true setting is not
suitable for a broker that must call remote provider APIs. Such a deployment needs
an explicitly designed egress policy rather than blindly removing the restriction.

The CLI handles SIGINT/SIGTERM by closing the server and removing only the socket
inode it created. It does not provide socket activation, a health endpoint, high
availability, a default mediator factory or automatic secret/key provisioning.

The worker uses UnixDomainBrokerClient with socket_path and expected_server_uid set
to the broker UID. Its signing callback receives the fresh BrokerSessionContext; it
must place the session ID and channel-binding digest into the schema-valid signed
broker operation.
The test suite launches the broker in a distinct child process. A separate root-only
CI job runs a broker under UID 0 and a worker under the `nobody` UID. It verifies that
the worker can retrieve the contents of a broker-read mode-0600 test file through
the group-restricted socket while direct access to that same file is denied. This
establishes one constrained cross-UID local access-control fixture, not a general
host sandbox or complete mediation of all resources.

Before deployment, run broker and worker under separate service identities, verify
socket ownership and permissions, demonstrate that the worker cannot open protected
storage or reach provider credentials directly, and run adversarial bypass and
concurrency suites under those actual service users.
