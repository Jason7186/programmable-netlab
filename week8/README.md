# Week 8: give my intent a schema

My Week 7 `intent.yaml` kept its rules in comments, and `sync.py` checked them in Python. Now the rules
live in a YANG module, `wic2005-intent.yang`, and nothing reaches the API unless the intent passes it.

My block is 10.85.0.0/16 (student ID ending 4885).

## What's here

| File | What it is |
|------|------------|
| `wic2005-intent.yang` | my model, revision 2 (2026-12-11) |
| `old/wic2005-intent.yang` | revision 1, for `--check-update-from` |
| `scratch/wic2005-intent.yang` | a breaking change (enum `icmp` removed), only to show pyang flagging it |
| `intent.yaml` | my intent, copied from week7 |
| `validate.py` | turns the YAML into RFC 7951 JSON (`to_json()`) and asks yanglint |
| `sync.py` | Week 7's sync, now calling `validate()` before anything else |
| `tests/` | `good.yaml` and 22 `bad-*.yaml`, each breaking one rule |
| `evidence/tests.txt` | `sh run_tests.sh`: all 23 behave as expected |
| `evidence/gate.txt` | sync.py on bad intents, with and without credentials, plus the API audit (0 writes) |
| `evidence/update.txt` | revision 2 is compatible; the scratch change is flagged |
| lab files | `example-vlans.yang`, `example-wifi.yang` (+ `old/`), the JSON test data |

Run it in the yanglab container:

```
python3 validate.py intent.yaml
sh run_tests.sh
pyang --strict wic2005-intent.yang && pyang -f tree wic2005-intent.yang
python3 sync.py intent.yaml --dry-run      # needs LAB_USERNAME / LAB_PASSWORD in the environment
```

## The model

```
module: wic2005-intent
  +--rw intent
     +--rw student-id-last4    string
     +--rw vlan* [id]
     |  +--rw id      uint16
     |  +--rw name    name
     +--rw acl-entry* [description]
        +--rw description    string
        +--rw action         enumeration
        +--rw src            own-prefix
        +--rw dst            own-prefix
        +--rw protocol?      enumeration
        +--rw port?          inet:port-number
        +--rw log?           boolean
```

Where each rule lives:

| Rule | How the model enforces it |
|------|---------------------------|
| VLAN ids 2 to 4094 | `range "2..4094"` on `id` |
| each VLAN once | `id` is the list key, so a repeat is a duplicate instance |
| at least 6 VLANs | `min-elements 6` |
| names 1 to 32 letters, digits, `-`, `_` | typedef `name`: `length "1..32"` + `pattern` |
| at least 4 ACL entries | `min-elements 4` |
| every entry has a unique description | `description` is the list key: a key can't be missing and can't repeat |
| addresses only from 10.85.0.0/16, always with a length | typedef `own-prefix`: `inet:ipv4-prefix` plus a pattern that pins `10.85.` and a length of /16 to /32 |
| at least one permit, one deny, one with a port | three `must` statements on the `intent` container |
| a port only on tcp or udp, 1 to 65535 | `inet:port-number` with `range "1..65535"`, and a `must` on `port` that checks `../protocol` |
| protocol tcp/udp/icmp/any, default any | enumeration with `default "any"` |

I keyed the ACL by description so the uniqueness rule comes free. The list is `ordered-by user`
because ACL order matters. A port with no protocol is caught too: the default `any` is filled in
before the `must` runs (`bad-port-on-any.yaml`).

`to_json()` only renames keys (`vlans` to `vlan`, `acl` to `acl-entry`, `_` to `-`) and drops YAML
nulls. It never fixes or checks a value. An unknown key is passed through renamed, so yanglint
rejects it rather than Python quietly dropping it.

## G5: answers

**1. Rules I couldn't express in YANG, or only awkwardly.**
The address rule was the awkward one. "Inside 10.85.0.0/16" is arithmetic, but YANG only gave me a
regex over the text, so I wrote out what a valid octet looks like and limited the length to /16 to
/32. It works, but nobody would call it readable. The rule I couldn't express at all is "no host
bits set". `10.85.40.5/24` passes my model: the pattern only checks the text. libyang then quietly
stores it as `10.85.40.0/24` (I checked with `yanglint -f json`). The lab API rejects the same
entry with `422 src must be a network in CIDR form`. So the model and the API disagree, and if I
meant one host I'd have silently got a whole /24. Other rules that don't fit are things like
"this entry is shadowed by an earlier one" or "VLAN 1 already exists on the API". Those need
arithmetic over prefixes or knowledge of the device's current state. They belong in the server
(the API or the device) because it owns the truth and every client gets the same check. A copy in
sync.py would only protect my own script.

**2. One model for the whole class, "addresses from the owner's block".**
Keep `student-id-last4` and make the address rule a `must` that builds the prefix from it:
`must "starts-with(., concat('10.', number(substring(/wi:intent/wi:student-id-last4, 3)), '.'))"`.
`number()` turns `05` into `5`, which matches the no-leading-zero rule. I tried it on a copy of my
model: my intent still passes, and the same intent with ID `4805` is rejected on every `src`. The length rule (/16 or
longer) stays a pattern. Another way is a shared base module, with each student adding a small
`deviation` module that narrows the address type to their own block. The `must` version keeps
everything in one file. The deviation version is cleaner if the block isn't derived from the ID.

**3. What would be `config false` in the Week 7 API.**
The ACL entry `id`, which the server assigns and nobody sets. The whole `devices` inventory
(`model`, `os_version`, `mgmt_ip`), because the network reports it. And the audit log, a record of
what happened. `X-Total-Count` and a token's `expires_in` are state too.

**4. What a model-validated 422 would tell the client.**
Today a bad VLAN comes back as one sentence, and only the first problem. Validated against my
model, the error could carry the exact path of the bad node (`/wic2005-intent:intent/vlan/id`), the
rule that failed with its own message, and every problem at once. RESTCONF (RFC 8040) puts this in a
standard error format with an `error-path`. The schema is also published, so the client could run
the same check before sending anything. My gate in sync.py is that idea.

**5. Which G4 change would break a client, and why mine didn't.**
The scratch change, removing `icmp`, breaks clients. My own intent has an icmp entry
(`mgmt-ping-everything`), so it would stop validating. Any client that sends icmp would be
rejected, and pyang also points out that the enum value of `any` shifts from 3 to 2. Revision 2
only adds an optional `log` leaf with a default, so every old intent means the same thing.
sync.py didn't break because `normalise()` only copies the six fields the API stores. A new field
can't create a difference that never goes away. That cuts both ways, though: the lab API has no
log field, so sync.py ignores `log: true` without saying so.

**6. A measured value such as round-trip time.**
That's state. The device measures it and nobody configures it. In YANG it's a leaf marked
`config false` (it would show as `+--ro` in the tree), and I'd read it from the `<operational>`
datastore, which holds configuration and state together.

## Lab notes (Steps 1 to 7)

- **Step 1.** The `interface` list is keyed by `name`: `/interfaces/interface[name='eth1']`. I can
  set `name`, `description`, `type`, `enabled` and `link-up-down-trap-enable`. `admin-status`,
  `oper-status`, `if-index`, `phys-address` and `statistics` are read-only.
- **Step 2.** Prefix length of 10.85.1.1/24 on eth1:
  `/interfaces/interface[name='eth1']/ietf-ip:ipv4/address[ip='10.85.1.1']/prefix-length`, and over
  RESTCONF
  `/restconf/data/ietf-interfaces:interfaces/interface=eth1/ietf-ip:ipv4/address=10.85.1.1/prefix-length`.
- **Step 7.** Adding the optional `max-clients` was COMPATIBLE. Of the three breaking changes,
  pyang caught "passphrase mandatory" (`mandatory 'true' is illegally added`) and "remove hidden"
  (`illegally removed`). It said COMPATIBLE when I narrowed passphrase to 12..63, which is still
  breaking: a 10-character passphrase that was valid now fails.

**Wrap-up.**
1. `type` is an identityref so IANA can add a new interface type to `iana-if-type` (or a vendor in
   its own module) without a new revision of `ietf-interfaces`. An enumeration would freeze the list
   inside the module.
2. IPv4 is an augment because not every interface carries IP, and the two models change on their
   own schedules in separate RFCs. A device can implement interfaces without ietf-ip.
3. interfaces.json has no state: `oper-status`, `if-index`, `statistics` and the other leaves the
   model makes mandatory for a device. The device supplies them, in `<operational>`.
4. `pyang --strict` checks the module itself: syntax, unknown types and prefixes, bad paths, a
   missing revision. Only yanglint checks data, so only yanglint catches ranges, patterns, `must`,
   leafrefs and missing keys. pyang never sees any data, so it can't tell whether a value fits.
5. `--check-update-from` missed the narrowed length. Running the old version's valid test data
   through the new module with yanglint would have caught it, and so would a human review of every
   changed restriction.

## AI use

I used Claude Code (Claude Opus 5.5) for this assignment, and for the Week 7 sync.py it builds on.
It wrote the first versions of `wic2005-intent.yang`, `to_json()` in `validate.py`, the changes to
`sync.py`, the script that produced the `tests/` files, and drafts of the answers above. It also ran
the commands in the yanglab container that produced `evidence/`. I read and checked all of it, ran
the tests and gate myself, and edited the answers so they describe my own model.
