# DW-Lab Enrollment Registry

A Linux local registry and OpenSSH target dispatcher for named task grants.
Versions 0.2.0 and 0.3.0 add local provider staff-policy management and
execution of explicitly enabled no-argument tasks through separate Unix sockets.
No web service, CMK dependency, remote package installation
or automatic host-key enrollment. Key grant creation still requires access as
the OS identity owning the central registry.

## Install

Requires Python 3.10+ and, on the registry machine, `/usr/bin/ssh-keygen` from
OpenSSH. On targets, use OpenSSH with `restrict` and `expiry-time` support
and synchronized clocks. Build with `make wheel` (requires setuptools, wheel
and build), then install the wheel into an administrator-controlled Python
environment with `python -m pip install --no-index --no-deps PATH_TO_WHEEL`.
On the target, install into the environment whose interpreter you register
below; it must not be writable by the SSH task account.

## Issue a Grant

Provision a dedicated central registry directory owned by the registry
operator, mode 0700. The default is `/var/lib/dwlabenroll`; use `--state-dir`
before the subcommand to select another. Use local storage with file locking
and atomic rename. From the registry operator's local shell:

```sh
dwlabenroll system-register --system example-site --customer example-customer
dwlabenroll task-register --system example-site --task example.status \
  --account dwlab-task --python /opt/dwlabenroll/bin/python3 \
  --handler /opt/example/bin/status
dwlabenroll grant-issue --system example-site --task example.status \
  --request-id example-install-01 --expires-at "$EXPIRY_UTC"
dwlabenroll grant-list --system example-site
```

Set `EXPIRY_UTC` to a future `YYYY-MM-DDTHH:MM:SSZ` timestamp at most 30
days away. Keep the request ID and deadline stable across build retries.
An exact retry returns the same unexpired grant; a changed request or a
second unexpired grant for the same system/task is rejected. To change a
task definition, register a different name and retire the old
one. Do not register general interpreters or tools that can execute other
commands as task handlers.

Key material is at `keys/<customer>/<system>/<task>/<grant-id>/identity`
under the registry. The CLI never outputs the private key. Keys have mode
0600, no passphrase for unattended operation, and must stay on the central
system. Protect registry and key backups, and restrict and encrypt storage
according to the provider's policy; POSIX permissions are not encryption.
The metadata file contains audit events and public keys, not private keys.
On an unclean interruption during issuance, there can be an unreferenced
private key directory. Do not distribute it or adopt it. Review such
directories against the registry with all issuers stopped before cleanup.

## Product-Scoped Onboarding (0.6.0)

Use `--provider dwlab --product cmk` (before the subcommand) to select a
product. Each provider/product has separate orders, private keys, audit
records, and derived `<provider>-<product>-operators` and
`<provider>-<product>-admins` groups. The separate
`<provider>-<product>-managers` group delegates staff management as of 0.8.0.
Managers can use the same OS identity for staff work if it is independently
assigned an operator or admin role. IDs may contain lowercase letters,
digits and underscores, start with a letter, and must fit the derived OS
group name limit. The older unscoped registry is not migrated or granted
access to any product automatically.

The deployment installer provides `dwlabenroll-enable-product PROVIDER PRODUCT`,
which prepares the product groups, policy, and local sockets. Product
setup calls it once. Product generators register the order and tasks, issue
normal task-key grants, and call root-only `order-host-prepare` with the
minimum role for each task and the provider VPN source address. This
operation returns a secret on stdout: capture it into a private file, do not
log it or include it in container images.

The satellite installer keeps its own SSH host key on customer storage.
It presents a public, order-authenticated proof, not the bootstrap secret.
The product's trusted VPN connection callback supplies the assigned
address and submits the proof over stdin to `order-host-confirm`. A valid
proof pins the key. A subsequent connection can refresh the address but
cannot replace that key. Inspect status with `order-host-show --customer ORDER`.
No manual host pin or generic network command is exposed in product mode.
Full key replacement requires a separately reviewed re-enrollment; an
unexpected replacement is not silently trusted.

Example request as a named member of the product group:

```bash
dwlabenroll --product cmk run --customer tcom-hamburg --task cmk.enrollment-check
```

An authenticated host binding does not grant consent. Customer authorization
and a current key grant are still enforced when the task runs.

### Delegate Product Staff Management (0.8.0)

Root appoints managers by adding named OS users to the product's manager
group, for example `sudo usermod -aG dwlab-cmk-managers alice`. From a new
login, Alice runs the following as herself, without sudo:

```bash
dwlabenroll --product cmk product-staff-grant --user bob --role operator
dwlabenroll --product cmk product-staff-show --user bob
dwlabenroll --product cmk product-staff-revoke --user bob --role operator
dwlabenroll --product cmk product-staff-audit
```

Managers manage supplementary membership in the operator and admin groups
of their own product, across all of its orders. They cannot change their
own memberships. Root or another manager can give a manager a staff role
without creating a second OS account. The grant takes effect for task
requests after the staff user logs in again; removing a role blocks new
gateway calls once the OS directory reflects the change. To remove all
staff access, revoke both roles if assigned. Existing Checkmk accounts and
sessions are outside the scope of this operation.

Creating OS users, assigning managers, changing product policy or SSH
pins, issuing grants, and customer acceptance are not delegated. The
commands only edit locally managed role groups via shadow-utils. They
do not write to LDAP or change a user's primary group. Audit records
contain the verified requester, target user, role, and result.

## Unscoped Provider Roles by Customer Order (0.5.0)

In provider-role mode, one customer order names one satellite. For example,
`tcom-hamburg` and `tcom-berlin` are independent orders with independent
customer approval. The task runner takes `--customer` and `--task`; it
looks up the internal system identity and pinned SSH endpoint. Existing
systems and private key paths are not renamed.

Root manages the registry, tasks, endpoints and role policy. The provider
manages staff in OS groups, not per-customer staff records. Operators can run
operator tasks for every order where root configured them. Admins can also
run admin tasks, but neither role can manage enrollment staff, change pins,
or grant itself permission. An operation that manages other users should
not be published to either role. For typed self-onboarding, the gateway
supplies the verified OS username to the product handler; that handler
must enforce that only the caller's own account is created. Enrollment
does not create product accounts itself.

For a new order, root can use `customer-register --customer tcom-hamburg`.
`task-register`, `task-list`, `grant-issue`, and `grant-list` accept
`--customer` instead of `--system`. Register the task and issue and deliver
its public authorization as before. Root then configures the approved task
and minimum staff role, using the existing verified VPN addresses and SSH
host public key:

```bash
sudo dwlabenroll order-target-set --customer tcom-hamburg --task monitoring.status \
  --role operator --address 10.81.0.2 --source-address 10.81.0.1 \
  --host-key "$verified_satellite_host_key"
sudo dwlabenroll provider-policy-enable \
  --operator-group dwlab-operators --admin-group dwlab-admins
```

The OS groups must already exist and be distinct. The gateway socket is
local-only and verifies OS peer credentials. The existing
`dwlab-enroll-deploy` socket uses `dwlab-enroll-operators` for transport
access; staff on that installer must also be allowed to connect to the
socket. That group does not authorize tasks in provider-role mode. Run
the request as the named staff user, without sudo:

```bash
dwlabenroll run --customer tcom-hamburg --task monitoring.status
```

The current key grant and the customer's installed authorization are still
required for each task. Admin membership does not override them. Use
`order-target-clear --customer ORDER --task TASK` to stop new calls from
this gateway, or `sudo dwlabenroll audit-list --customer ORDER` for the
provider audit log. Removing a staff member from the OS role stops new
gateway calls; it does not cancel running jobs or revoke product logins.

**Upgrade:** Back up the private registry first. Stage the new order targets
explicitly and review both OS groups before enabling the policy. Cutover
refuses any existing customer with multiple systems. It archives the old
staff scopes and target pins without translating them into global privileges,
then rejects legacy gateway requests and the old staff-management commands.
Unconfigured tasks stay disabled. Product-side customer consent is not
changed by cutover. Do not treat installing an older wheel as a rollback of
the policy; plan both registry state and deployment together.

## Legacy Provider Staff Policy (0.2.0)

On the provider server, create named OS accounts through the existing identity
system. Group `dwlab-enroll-managers` is eligible to manage staff policies;
`dwlab-enroll-operators` is eligible for operator access. Use the optional
management socket from `dwlab-enroll-deploy`; neither group gets registry file
access. Register at least one system for each customer before defining
its manager scope. The provider administrator (local root) sets or replaces the
entire scope, and `--clear` removes it:

```sh
sudo dwlabenroll manager-set --user dana --customer example-customer
```

As the assigned manager, without sudo:

```sh
dwlabenroll staff-onboard --customer example-customer --user alex
dwlabenroll access-grant --customer example-customer --user alex \
  --system example-site --task example.status
dwlabenroll access-show --customer example-customer --user alex
dwlabenroll access-revoke --customer example-customer --user alex \
  --system example-site --task example.status
dwlabenroll audit-list --customer example-customer
```

Managers cannot grant themselves access or assign other managers. Group
membership alone does not grant a customer scope. `--system ALL` operates on
the current systems of exactly one customer (up to 100), never future systems.
Granting to a set is all or nothing: every system must already define the
selected task. `staff-offboard --customer CUSTOMER --user USER` removes all
of that account's grants for the customer. Offboard a departing account and
clear any manager scope before retiring or reusing its OS identity. A changed
UID does not inherit the old account's grant; membership is read from NSS on
each request, subject to directory caching.

`access-show` distinguishes stored grants from those currently eligible in
the provider policy. It does not imply that a customer has accepted the service
or that a usable satellite key exists. Allowed and denied requests reaching the
service are recorded with the verified UID, action, target, result, and request
ID. `audit-list` returns the last 100 events for the selected customer;
OS-level refusals to connect to the socket do not reach the application audit.
The staff management socket never runs an SSH task or exposes keys. It cannot
override the satellite owner's consent or manage any employee's passwords.

## Run an Approved Task (0.3.0)

An administrator binds a registered satellite to one registered, no-argument
task and pins that satellite's Ed25519 SSH host key. Obtain the public key
from an authenticated administrator or trusted satellite console and verify its
fingerprint through a trusted channel. Do not enroll a key from an unauthenticated
network scan. Pass only the `ssh-ed25519 BASE64` fields, not its comment.

```sh
sudo dwlabenroll gateway-target-set --system example-site --task example.status \
  --address "$SATELLITE_VPN_IPV4" --source-address "$PROVIDER_VPN_IPV4" \
  --host-key "$VERIFIED_HOST_KEY"
sudo systemctl enable --now dwlabenroll-gateway.socket
dwlabenroll run --customer example-customer --system example-site --task example.status
```

Run the last command as the named provider operator, not via sudo. It needs
a current OS operator membership, a staff grant for this customer, system, and
task, and a current provider key grant. The worker connects directly to IPv4
port 22 from the configured VPN source. If the satellite address or verified
host key changes, a provider administrator must update the pin. The target still
enforces local consent. A failed SSH connection or authentication does not by
itself indicate customer suspension.

The gateway returns a request ID and completion status, never SSH output or
keys. Audit records include denials and a durable admission event before SSH,
followed by the outcome. A lone admission means the outcome is unknown, not that
the task should be retried. Revocation blocks new requests, not work already
admitted. `sudo dwlabenroll gateway-target-clear --system example-site` disables
new gateway requests for that target without touching customer consent.
The ordinary `run` operation accepts no task arguments, usernames,
passwords, or SSH options. Typed task input, described below, is a
separate opt-in protocol; the enrollment product never configures Checkmk.

## Install the Target Authorization

As the target administrator, install a fixed root-owned handler with trusted
root-owned directory ancestry. Configure a dedicated non-root account with
no additional authentication methods, generic sudo rules or writable startup
files. Install the grant's **complete** `authorized_keys` line (not its bare
public key) in the root-managed key file for that account on the named target
only. For a root-owned `AuthorizedKeysFile`, make it readable but not writable
by the target account (e.g. 0644); it contains public keys only. The line
binds the key to a dispatcher and expiry; the target account
and system binding also depend on where you install the line. Do not reuse
the same line on another host.

Verify the SSH host key against a fingerprint obtained through a trusted
channel before connecting. Use the issued identity to connect to the
dedicated account and request exactly `example.status`. An empty request,
other command or arguments are denied. The target runs the fixed handler as
that account, without inherited caller environment. Ordinary tasks receive
no stdin. OpenSSH policy
must not override the forced command or relax forwarding restrictions. Use
the product's own reviewed privilege boundary if a task needs elevation.
The enrollment deployment does not install a privileged handler or grant
customer-host login.

## Revoke or Remove

`dwlabenroll grant-revoke --grant-id ID` records **central** revocation.
It is not remote removal and does not invalidate a copied private key.
Remove the line from the target's authorization file to revoke before expiry;
check the key can no longer connect. No automatic target-removal verification
is provided. Expiry blocks new authentication; it does not terminate an
already executing task. Sessions are subject to the dispatcher timeout.
To remove the deployment, first retire target authorizations, then archive
the relevant audit records and remove the private state and wheel per the
provider's retention policy. Never remove other SSH authorizations.

## Test

`make test` requires pytest and OpenSSH key generation. The standalone
`tests/ssh_acceptance.py` runs a disposable loopback-only sshd as root using
an installed wheel and a named existing non-root account. It uses separate
host keys, ports and authorization files and does not modify the main sshd
or an account's real authorized keys. Run with the installed interpreter:

```sh
sudo /path/to/enroll-venv/bin/python -I tests/ssh_acceptance.py --account TEST_ACCOUNT
```
### Typed task input (0.4.0)

Ordinary `run` tasks still receive no stdin. A root-registered task can
declare `--input-kind operator-password-v1`. Its forced command accepts
only that task name and a bounded stdin frame, not extra SSH arguments.
Authorized operators use `dwlabenroll --provider PROVIDER --product PRODUCT
run-with-password --customer ORDER --task TASK`. Supply `--system` only
with a legacy unscoped policy. The temporary password is prompted for
with echo disabled. It must contain 16-128 printable ASCII characters
without spaces. The CLI explains any violation before asking for
confirmation, and the gateway applies the same checks to direct requests.
For unattended use, `--password-stdin` reads one bounded line from a
private pipe. The provider gateway supplies the operator name from the
Unix peer UID and uses a verified pinned SSH host key. The payload and
temporary password are not included in the registry, invocation
arguments, environment, command output, or audit events. This protocol
does not grant shell access or modify target application authorization.
