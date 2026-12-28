# How machines identify themselves

Every machine has an Ed25519 key of its own. It makes the key itself, and the private half never leaves it. The control plane keeps the public half and has a key of its own, which machines pin when they register. No secret is shared between machines, so one machine can be cut off without touching the others, and a stolen one can't pose as another.

`pkg/deviceauth` holds all signatures, codes and names, and `pkg/cmdsig` signs commands. Agent and server both use these packages. What is described here as signed is signed there; nothing else may build a signature.

## States and scopes

| State | The server |
| --- | --- |
| `pending` | takes metrics, and sends no command at all |
| `approved` | sends what the scope allows |
| `revoked` | refuses the connection |

| Scope | Commands the server sends |
| --- | --- |
| `reporting` | `agent_update` only |
| `full` | all of them |

An administrator approves a machine and chooses its scope. `device_state` (below) is sent in every state but `revoked`. The server enforces all this. An agent has no way to ask about another machine, in any state.

An agent whose own configuration says `"mode": "reporting"` refuses every command but `device_state` and `agent_update`, whatever the server says. For `agent_update` it then ignores the repository and tag that the server names, and takes the newest official release.

## Registering with a pairing code

1. Somebody signed in to the control plane asks for a code: `POST /api/devices/codes`. The server keeps only its hash. A code works once, for 10 minutes.
   - An administrator's code may lead to any scope.
   - Anybody signed in may ask for one with `{"scope":"reporting"}`, which can never lead to more than `reporting`. Sunday does this for its own device after sign-in, so nobody types anything.
2. The machine makes its key, and sends `POST /api/devices/register` with a `deviceauth.Registration`. This endpoint needs no sign-in. Attempts are limited per address and overall.
3. The server answers with `deviceauth.Registered` and lists the machine as `pending`.
4. Machine and dashboard show the same check number (`deviceauth.CheckNumber`). An administrator compares them and approves.

Without a good code nothing is stored or listed. Failures all look the same: `403 {"error":"bad_code"}` for a wrong, used and expired code alike. `400 {"error":"bad_request"}` is a malformed request or a bad signature, `409 {"error":"name_taken"}` a name that is registered already (only told to somebody with a good code, and the code stays good), `429 {"error":"rate_limited"}` too many attempts, with `Retry-After`.

On the machine: `compute-agent pair <server> [code]` asks for the code if it isn't given, stores the identity, prints the check number and says that an administrator has to approve it.

## Connecting

`GET /ws/agent?auth=key`, upgraded to a WebSocket. Messages have the usual envelope, `{"event": …, "data": …}`.

1. Server: `challenge` `{"nonce": serverNonce}`.
2. Agent: `hello` `{"clientId", "nonce": agentNonce, "sig": Session.SignConnect}`.
3. Server: `hello_ack` `{"state", "scope", "sig": Session.SignWelcome}`. The agent checks this against the key it pinned, and disconnects if it is wrong.

The server gives the agent 10 seconds for `hello`, reads at most 4 KiB for it, and answers every failure by closing with code 4401 and the reason `authentication failed`; a revoked machine gets 4403 and `revoked`. The connection counts as the machine's, and replaces an older one, only after step 3.

Commands are `signed_command` as before, signed with `cmdsig.NewKeySigner(serverKey, session.ID())`.

`device_state` `{"state", "scope"}` is a signed command that tells a connected agent about a change. Revoking a machine closes its connection.

## Moving existing machines off the shared secret

Machines from before this have `authToken`, one secret for all of them.

1. The agent starts, finds `authToken` and no identity, makes a key, and stores it (`identity.json`, mode 0600) before it uses it. If it can't store it, it logs an error and goes on with the shared secret.
2. It connects with the shared secret as before.
3. The server sends the signed command `identity_offer` `{"serverPublicKey", "nonce"}` to every machine that connects with the shared secret. An agent from before this ignores it.
4. The agent answers `identity_register` `{"publicKey", "sig": deviceauth.SignMigration}`.
5. The server registers the machine as `pending` under the name it is connected with, unless that name has a key already, and sends the signed command `identity_accepted` with a `deviceauth.Registered`. From then on the name can't connect with the shared secret.
6. The agent stores the server's key, removes `authToken` from its configuration file, and connects with its key. If the file can't be changed, or the secret comes from the environment (`AUTH_TOKEN`), it logs an error at every start and reports `sharedSecretPresent: true` in its stats, but doesn't use the secret.

So each machine has to be approved once, and nothing is typed on it. The server lists the machines that still use the shared secret. When there are none, an administrator turns it off, and `authToken` can go from the server's configuration. A server without `authToken` never accepts it.

Going back to an older agent on a migrated machine needs the secret put back in its configuration and the machine removed on the server.
