# conn3x-ui

A web UI for [Conn3x](https://conn3x.org). You point it at a Git repository with circuits in it, press Plan, and it shows you what would change on each host, step by step, while Conn3x is still working it out. Press Apply, and exactly that plan runs.

It's one binary. It runs the `conn3x` CLI as a child process for every run and reads the `-json` stream through [conn3x-exec](https://github.com/conn3xorg/conn3x-exec), so a run here and a run in your terminal can't drift apart, and each project pins its own Conn3x.

**Experimental.** This is the second slice of the design in [conn3xorg/conn3x#525](https://github.com/conn3xorg/conn3x/issues/525), so its settings and pages may change between releases. Try it on a project you can rebuild first. [Maturity](https://docs.conn3x.org/reference/maturity) says what the word means.

## Install

Since v0.4.0, conn3x-ui comes from the same package repositories as Conn3x, so one `apt upgrade`, `dnf upgrade`, `brew upgrade` or `scoop update` keeps both current. It needs `git` and a `conn3x` binary beside it, so these install Conn3x too:

```sh
# Debian and Ubuntu, after adding the Conn3x apt repository: https://docs.conn3x.org/install
sudo apt install conn3x conn3x-ui git

# Rocky Linux, RHEL, AlmaLinux and Fedora, after adding the Conn3x dnf repository
sudo dnf install conn3x conn3x-ui git

# macOS
brew install conn3xorg/tap/conn3x
brew install --cask conn3xorg/tap/conn3x-ui

# Windows
scoop bucket add conn3x https://github.com/conn3xorg/scoop-bucket
scoop install conn3x/conn3x conn3x/conn3x-ui
```

The `.deb` and `.rpm` packages are signed with the Conn3x packaging key and put `conn3x-ui` in `/usr/bin`. They don't start it: how it runs is up to you, or to the circuit below. Each [release](https://github.com/conn3xorg/conn3x-ui/releases) also has a plain archive for Linux, macOS and Windows on amd64 and arm64.

To install it on a server, with `conn3x`, `git` and a systemd unit, apply [circuit-conn3x-ui](https://github.com/conn3xorg/circuit-conn3x-ui).

Or run the container image, which has both, plus an ssh client for `git@` URLs:

```sh
docker run -d --name conn3x-ui --stop-timeout 60 -v ui-data:/data -p 127.0.0.1:8080:8080 \
  ghcr.io/conn3xorg/conn3x-ui:vX.Y.Z serve -listen 0.0.0.0:8080 -data /data
docker logs conn3x-ui   # the admin password
```

`-listen 0.0.0.0:8080` is inside the container; `-p 127.0.0.1:8080:8080` keeps it on your machine. Publish it wider only with TLS in front, as [below](#run-it). The image runs as UID 65532, so a named volume just works; a host directory for `/data` must be writable by that UID. Add the key with `-e CONN3X_UI_KEY` or a mounted `-key-file`. `--stop-timeout 60` is there because `docker stop` waits only 10 seconds before it kills the UI, and stopping cleanly can take about 30, as [below](#what-an-apply-does); in Compose, it's `stop_grace_period: 60s`. On Kubernetes, set `terminationGracePeriodSeconds: 60`: the default of 30 seconds is just under what the UI needs.

The image carries the `conn3x` that was current when it was built. Want a project on a different one? Mount that binary into the container and give the project its path.

### Verify a download

`checksums.txt` is signed with [Sigstore](https://www.sigstore.dev/), keyless, by the release workflow. Check the signature, then the file you downloaded:

```sh
cosign verify-blob \
  --certificate-identity 'https://github.com/conn3xorg/conn3x-ui/.github/workflows/release.yml@refs/heads/main' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle checksums.txt.sigstore.json checksums.txt
sha256sum --check --ignore-missing checksums.txt
```

And the image:

```sh
cosign verify ghcr.io/conn3xorg/conn3x-ui:vX.Y.Z \
  --certificate-identity 'https://github.com/conn3xorg/conn3x-ui/.github/workflows/release.yml@refs/heads/main' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Each release also has SBOMs and a build provenance attestation: `gh attestation verify conn3x-ui_VERSION_linux_amd64.tar.gz --repo conn3xorg/conn3x-ui`.

`./conn3x-ui version` prints the release you have.

## Run it

To build it yourself, you need Go 1.27, `git` on PATH, and a `conn3x` binary.

```sh
go build -o conn3x-ui .
./conn3x-ui serve -listen 127.0.0.1:8080 -data ./data
```

The first start creates an `admin` account and prints its password to the log, once. Sign in at <http://127.0.0.1:8080>, add a project, press Plan. Then make everyone else an account under [Users](#users-and-roles).

`-data` is where the SQLite database and each run's saved plan live. Back it up like any other file. The database can live in [PostgreSQL](#postgresql-instead-of-sqlite) instead. Only one `serve` can use a `-data` at a time: a second one stops at start and says so.

If the UI is killed or crashes mid-run, the next start fails whatever runs it left queued or running, with "the instance running this stopped before it finished" at the end of their output, so the project's drift checks carry on.

Credentials need a key. Without one the UI runs, but won't save or use them:

```sh
(umask 077; openssl rand -base64 32 > conn3x-ui.key)
./conn3x-ui serve -listen 127.0.0.1:8080 -data ./data -key-file conn3x-ui.key
```

Or put the same base64 in `CONN3X_UI_KEY` instead of `-key-file`; the flag wins when both are set. The UI takes the variable out of its environment once it's read, so no run inherits it. Keep the key apart from `-data`'s backups: one without the other opens nothing. Lose the key and the saved credentials are gone; set them again.

### The key from a KMS or a secret store

`-key-command` runs a command and takes the key from what it prints, so the key can live in a KMS or a secret store and never sit on disk in the clear. Give `-key-file` or `-key-command`, not both; either wins over `CONN3X_UI_KEY`. The command runs in `sh -c` (`cmd /C` on Windows) as the UI's user, gets a minute, and sees no `CONN3X_UI_` variable, so no key and no other secret. A command that hangs is killed at the minute, on Unix with every process in its pipeline. What it prints on stderr goes to the UI's stderr, beside the log, so a cloud CLI's error shows there.

With AWS KMS, keep the key encrypted beside the UI:

```sh
(umask 077; openssl rand -base64 32 > conn3x-ui.key)
aws kms encrypt --key-id alias/conn3x-ui --plaintext fileb://conn3x-ui.key \
  --query CiphertextBlob --output text | base64 -d > conn3x-ui.key.enc
rm conn3x-ui.key
./conn3x-ui serve -data ./data -key-command \
  'aws kms decrypt --ciphertext-blob fileb://conn3x-ui.key.enc --query Plaintext --output text | base64 -d'
```

With Google Cloud KMS, the same, with `gcloud`:

```sh
gcloud kms encrypt --location global --keyring conn3x --key ui \
  --plaintext-file conn3x-ui.key --ciphertext-file conn3x-ui.key.enc
./conn3x-ui serve -data ./data -key-command \
  'gcloud kms decrypt --location global --keyring conn3x --key ui --ciphertext-file conn3x-ui.key.enc --plaintext-file -'
```

With Azure Key Vault, keep the key as a secret:

```sh
./conn3x-ui serve -data ./data -key-command \
  'az keyvault secret show --vault-name my-vault --name conn3x-ui-key --query value --output tsv'
```

The same works for anything with a CLI that prints a secret, such as `bao kv get -field=key secret/conn3x-ui` or `op read op://ops/conn3x-ui/key`. The machine the UI runs on needs the right to decrypt or read, and nothing more: an instance role, a workload identity or a managed identity, rather than a long-lived cloud key.

At start, the UI opens one saved credential and one event rule's secret with the key. If either won't open, the UI doesn't start, so a wrong key shows up now and not at the first run that needs it. Start without a key while credentials are saved and the log says how many, and that their projects' runs will fail until the key is back.

To move to a new key, stop the UI (every instance of it, on a shared PostgreSQL database), then re-seal every credential under it:

```sh
(umask 077; openssl rand -base64 32 > conn3x-ui.key.new)
./conn3x-ui rotate-key -data ./data -old-key-file conn3x-ui.key -new-key-file conn3x-ui.key.new
mv conn3x-ui.key.new conn3x-ui.key
```

`CONN3X_UI_KEY` and `CONN3X_UI_NEW_KEY` work in place of the two flags, and so do `-old-key-command` and `-new-key-command`, so a key can move from a file to a KMS, or from one KMS key to another. It's one transaction: if the old key doesn't open every credential, nothing changes. The audit log records the rotation with a count, never a key or a value. Start the UI with the new key; the old one opens nothing any more, but backups of `-data` made before the rotation still need it.

### PostgreSQL instead of SQLite

SQLite is the default, and for one instance it's enough. Speed isn't a reason to switch: a store filled as 2,000 hosts would fill it over 90 days, 1.8 million step results, answers each fleet query in well under a second ([conn3x-ui#72](https://github.com/conn3xorg/conn3x-ui/pull/72)). Switch when you want the database somewhere else: a managed PostgreSQL with its own backups and point-in-time restore.

Make two roles, both with passwords: an owner that creates and migrates the schema, and the role the UI runs as. A run shares the UI's host and its network, which it needs for SSH, so it can reach the database too: never let either role in on `trust` or `peer` auth, or a run signs in as it. A password the runs can't read, or a client certificate they can't, is what keeps them out.

```sql
CREATE ROLE conn3x_ui_owner LOGIN PASSWORD '...';
CREATE ROLE conn3x_ui LOGIN PASSWORD '...';
CREATE DATABASE conn3x_ui OWNER conn3x_ui_owner;
\c conn3x_ui
ALTER SCHEMA public OWNER TO conn3x_ui_owner;
```

Start the UI once with the owner's URL, which creates the schema and the `admin` account, then stop it and give the UI's role what it needs, without the right to change the audit log:

```sql
GRANT USAGE ON SCHEMA public TO conn3x_ui;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO conn3x_ui;
REVOKE UPDATE, DELETE ON audit FROM conn3x_ui;
ALTER DEFAULT PRIVILEGES FOR ROLE conn3x_ui_owner IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO conn3x_ui;
```

From then on, pass the UI's own URL in a file or in `CONN3X_UI_DATABASE`:

```sh
(umask 077; echo 'postgres://conn3x_ui:PASSWORD@db.example.com/conn3x_ui?sslmode=verify-full' > conn3x-ui.database)
./conn3x-ui serve -listen 127.0.0.1:8080 -data ./data -database-file conn3x-ui.database -key-file conn3x-ui.key
```

When a later release adds to the schema, the UI's role can't, and start stops with `permission denied`: start that release once with the owner's URL, as the first time. Two instances starting at once take turns to migrate.

The audit log's triggers refuse every change and delete, but they're the owner's: the owner can disable them, so keep its password away from the UI's host. On PostgreSQL an entry's ID can skip numbers, since a failed write still uses one up; an export picks up after the last ID it read either way.

`-database URL` takes only a URL with no password in it, such as one that signs in with a client certificate, since any process on the host can read a command line. The UI takes `CONN3X_UI_DATABASE` out of its environment once it's read, so no run inherits it, and it never logs or shows the URL. `PGPASSWORD` gets no such care: every run would inherit it. At start the UI warns when the URL has no password, passfile or client certificate, and when it names another host without `sslmode=verify-full` or `verify-ca`, since anyone in between could then read or change what it sends. It opens at most 10 connections, and gives up after 30 seconds when the database doesn't answer. It's tested on PostgreSQL 17, and needs 12 or later built with ICU, as the official images are.

`-data` is still needed, for each run's checkout and credential files while it runs, and `rotate-key` takes the same `-database-file`. A new database starts empty; to bring an existing SQLite store along, see the next section.

#### Moving from SQLite to PostgreSQL

`copy-to-postgres` copies a SQLite store into a new PostgreSQL database: users, sessions, projects, roles, credentials, event rules, API tokens, runs and their output, the fleet store, and the audit log, with the same IDs. Credentials and event rule secrets are copied sealed, so they open with the same key. Saved plans and apply reports move from `-data/runs` into the database, sealed with the key when you give it one. It's one transaction: anything goes wrong and the database is left as it was.

1. Make the two roles and the database as above, but don't start the UI on it: the copy creates the schema, and refuses a database that has anything in it.
2. Stop the UI. The copy doesn't check that you have, and a UI still running would keep writing to the SQLite file after the copy has read it.
3. Back up `-data`. The copy brings an older SQLite file's schema up to date in place, as starting the UI would, and otherwise only reads it.
4. Copy, with the owner's URL, since it creates the schema. Give the credentials key if there is one. With credentials or event rules saved, the copy won't go without it, and it checks that the key opens them first:

   ```sh
   (umask 077; echo 'postgres://conn3x_ui_owner:PASSWORD@db.example.com/conn3x_ui?sslmode=verify-full' > conn3x-ui.owner.database)
   ./conn3x-ui copy-to-postgres -data ./data -database-file conn3x-ui.owner.database -key-file conn3x-ui.key -dry-run
   ./conn3x-ui copy-to-postgres -data ./data -database-file conn3x-ui.owner.database -key-file conn3x-ui.key
   ```

   It prints each table's rows in SQLite and in PostgreSQL, and fails, keeping nothing, if any pair differs. `-dry-run` does the whole copy and the count, then rolls back; only the empty schema stays, with its ID sequences untouched. `run_counts` is rebuilt from the runs rather than copied, so a count that has gone to zero in SQLite isn't carried over. Shared-instance tables, such as leases and cancel requests, start empty. The audit log keeps every entry, and its triggers stay on: they refuse changes and deletes, not inserts. The copy adds one entry of its own, with how many runs, audit entries and saved files it brought.

   PostgreSQL refuses text with a NUL byte or invalid UTF-8, which a store from before conn3x-ui#90 can hold, say in a run's error or an audit entry. The copy drops each NUL and puts U+FFFD in place of each bad byte, as the UI does for everything it writes now, and the `cleaned` column counts the values it changed in each table. That's the one place the copy doesn't match SQLite byte for byte, and the audit log can't be fixed in SQLite first, since its triggers refuse changes.
5. Give the UI's role its grants, as for a new database, and start the UI with its own URL in `-database-file`. Keep `-data`: the UI still needs it for checkouts.

A saved plan or report that's a link, isn't a plain file, or is over 64 MB stops the copy, as it would stop a run.

#### More than one instance

Put two or more instances behind a load balancer, each with its own `-data`, the same database and the same credentials key, and it doesn't matter which one a browser reaches:

- **Signing in.** Sessions live in the database, and so does the key that signs an OIDC or GitHub sign-in on its way to the provider and back, so a sign-in can start on one instance and finish on another.
- **Scheduled checks** start once. The instances share a lease on the schedule in the database; whichever holds it starts the checks, and if it stops, another takes over within three minutes. The database also refuses a scheduled check while the project's last one is unfinished, for the moment the lease changes hands.
- **One run per project.** Before a run starts, its instance takes the project's lease and renews it while the run goes on, so two instances never run the same project at once: the second run waits, and says so in its output. An instance that can't renew a lease for 60 seconds stops its run as Stop now does, without waiting for running steps, which leaves Conn3x 30 seconds to save the state and stop and 30 more to spare before the 2-minute lease runs out and another instance could start.
- **Live output, Cancel and Stop now** work from any instance. Each reads a run's output from the database as it's written, about once a second, and a Cancel or Stop now pressed on one reaches the instance running the run within a couple of seconds.
- **Saved plans and apply reports** are kept in the database, sealed with the credentials key when there is one, since a plan holds whatever the state holds. Run without a key and the UI warns at start. With a key, a plan kept unsealed, from before there was a key, is refused: plan again, or run `rotate-key`, which seals it. `rotate-key` re-seals the rest, and removes any it can't open rather than fail, recording how many in the audit log; stop every instance before running it. A plan or report bigger than 64 MB, or that isn't a plain file, fails the run. Any instance can apply a plan another made.
- **An instance that dies** (a crash, `kill -9`, its host gone) doesn't leave its runs hanging. Each instance renews a lease of its own every 15 seconds. Once that lease and the project's have both run out, the instance starting scheduled checks fails the dead instance's queued and running runs at its next check, within about three minutes, and the project's schedule carries on. Its webhook and email hear about each one, just as they'd hear about any failed run, and the hosts its output got as far as land in the fleet store. Two instances never both send it. It can go unsent, though: if the instance that ended the run dies too before the notice goes out, nobody sends it, and a webhook or mail server that's down when it's sent isn't tried again, as with any other run. Cancel on such a run ends it at once, as no instance is left to hear the request.
- **`/metrics`** reads runs from the database, so any instance gives the same numbers, except the event request counts: each instance counts only the requests it took, so behind a load balancer, scrape every instance and add them up.

**Upgrading to this release** while older instances still run: runs that were queued or running when the schema changed, and runs an older instance starts afterwards, have no live instance on record. While any instance holds their project's lease they're left alone, but an older instance's run waiting for its project, with nobody holding the lease, can be failed under it. And an instance older than the release that notifies about runs the reaper ends can still finish a run a newer instance has already failed: the webhook and email then hear about that run twice, and its hosts' step results land in the fleet store twice. Don't roll the upgrade one instance at a time: stop every instance, upgrade, then start them again.

Listening on anything other than localhost? Put TLS in front. The session cookie is marked Secure off localhost, so plain http to another machine won't sign you in.

Behind that TLS proxy, start the UI with an `https://` `-public-url` too. Over TLS, the UI's cookies (`__Host-session`, `__Host-csrf`, and `__Host-oidc` or `__Host-github` during single sign-on) carry the `__Host-` prefix, so a page on a sibling subdomain, or anything on a plain-http path to the host, can't plant one. The UI knows it's on TLS when the connection itself is TLS or `-public-url` is `https://`. It never trusts `X-Forwarded-Proto`, which any client can send. On plain http to localhost the cookies keep their bare names, since browsers refuse a `__Host-` cookie that isn't Secure. With an `https://` `-public-url`, though, the cookies are Secure `__Host-` ones on every address, so browsing the UI at plain `http://localhost` (through an SSH tunnel, say) can leave some browsers not storing them: use the https URL instead.

**Upgrading to the release with `__Host-` cookies**: over TLS, the UI reads only the prefixed names and ignores a bare `session` or `csrf` cookie, so everyone signs in once more after the upgrade. Reading the old cookie and reissuing it under the new name would let a planted one through, and blocking that is why the prefix is there.

## A project

- **Git URL**: `https://`, `ssh://` or `git@host:repo`. The UI's host clones it for every run, shallowly, so it needs access without a prompt: a deploy key in `~/.ssh`, or one in the project's [credentials](#credentials). Don't put a token in the URL: it's stored as plain text, like the environment variables below.
- **Branch or tag** and a **path** inside the repository.
- **Conn3x binary**: a path, or `conn3x` for the one on PATH. Each project can pin a different one.
- **Environment variables**: `NAME=value` lines the run gets, such as `AWS_PROFILE`. Plain text in the database, so nothing secret: that goes in credentials.
- **Variables a plan may take**: variable names, one per line, such as `app_version` and `maintenance`. Each one gets a field beside **Plan**, so whoever may plan the project can say which version to deploy without a commit. See [Variables at plan time](#variables-at-plan-time).

### Variables at plan time

You want to deploy 1.4.2 today and 1.4.3 tomorrow. Committing a version bump each time is a chore, and putting `TF_VAR_app_version` in the project's environment changes every plan after it. So a site admin lists the variables a plan may take, and the planner fills them in when they press Plan.

- Names follow Terraform's: a letter or `_`, then letters, digits, `_` and `-`, up to 64 characters. Only names on the list are taken; a plan sent with any other is refused and nothing starts, so nobody can set `allowed_cidrs` from the form if you didn't list it.
- A value reaches the run as `TF_VAR_<name>` in its environment, never as `-var` on the command line, so it stays off the process list. The variable's own `type` and `validation` blocks check it, and a bad value fails the plan with the configuration's message.
- A value is at most 4096 bytes and can't hold a newline, a NUL or any other control character. A blank field isn't sent, so the configuration's default applies.
- The run page and the audit log show each value, so whoever approves the plan sees what was asked for. That also means a secret doesn't belong here: put it in [credentials](#credentials).
- A value wins over an environment line with the same `TF_VAR_` name. An apply uses the plan it applies, values and all.

Your configuration needs a remote state backend: S3, Azure Blob, GCS, `pg`, `http`, any of them. The UI holds no state, so losing the UI never loses state. A plan of a configuration with local state fails and says so. The check reads the backend Conn3x configured during `init`, so it works whichever file or module the backend block is in.

## Credentials

SSH keys, `become` passwords, cloud keys: each project keeps its own, under **Credentials** on its page. A credential has a name, a value, and how it reaches the run:

- **a file**: written to a private directory under `-data`'s `credentials` (`0700`, the file `0600`), with its path in `CONN3X_CRED_` plus the name in upper case. A file named `ssh_key` is at `$CONN3X_CRED_SSH_KEY`.
- **an environment variable**: the name is the variable, such as `AWS_SECRET_ACCESS_KEY`. It wins over an environment line with the same name.

Names are letters, digits and `_`, not starting with a digit, and unique in a project whatever their case. Saving a name that's there already replaces it.

Values are sealed with AES-256-GCM under the key, each bound to its project and name, so a value copied to another row won't open. Once saved, the page shows a credential's name, kind and when it was set, never its value. The directory is removed when the run ends, however it ends; if the UI itself dies mid-run, the next start removes what's left and logs how many. Nothing about a credential is stored with the run, and any value that turns up in a run's output or error is replaced with `<hidden>` before it's kept or shown.

Git gets the credentials too, so a project can bring its own deploy key: a file credential `git_key`, and a variable `GIT_SSH_COMMAND` set to `ssh -i "$CONN3X_CRED_GIT_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new`. For an https token, set git's own `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_0` and `GIT_CONFIG_VALUE_0` variables, such as `http.extraHeader` and `Authorization: Bearer TOKEN`.

## What a plan does

1. Writes the project's credentials into a private directory under `-data`, then `git clone --depth 1 --branch REF URL` into another.
2. `conn3x init -input=false`, then `conn3x plan -input=false -out=plan.bin`, both with `-json` and `-no-color`. Fill in **Limit hosts** (optional) with a Conn3x host pattern such as `web3`, `web*` or `web,!web3` to pass `-limit=<pattern>` and restrict the plan to matching hosts; the limit is validated server-side (up to 1,024 characters, cannot start with `-` or contain control/non-printable characters) and carried over when the plan is applied.
3. Every line of the stream goes to the database and to your browser as it arrives.
4. When it's done, the page groups the planned actions by host, then by `circuit.step`.
5. `plan.bin` is kept under `DATA/runs/ID/`, ready for Apply.

One run at a time per project; a second one waits its turn.

## What an apply does

A finished plan with changes gets an Apply button, as long as it's the project's newest plan, it hasn't been applied, and your [role](#users-and-roles) lets you apply it. Pressing it records who approved and when, then:

1. Clones the ref and moves to the commit the plan was made from, even if the branch has moved on since.
2. `conn3x init -input=false`, then `conn3x apply -input=false -report=report.json plan.bin` with the saved plan file, and `-no-color` on both. The stream goes through `-json-into`, since `-report` doesn't go with `-json`.
3. Streams the output as the plan did, and shows each host's steps with ok or failed and the seconds each took.

What was approved is what runs. If the state changed since the plan, Conn3x refuses the stale plan and the run fails with its error. A plan applies once; a newer plan in the project retires the older ones.

**Cancel** on a running plan or apply sends Conn3x an interrupt, as Ctrl-C would. No new step starts, and the steps already running get up to 10 minutes to finish, the grace Conn3x v0.64.0 gives them. Any still running after that are killed, then Conn3x saves the state and releases its lock. Meanwhile the run page says the running steps are finishing, and offers **Stop now**, which sends the second interrupt: Conn3x kills the running steps at once, part way through, and still saves the state. Stop now takes the same role as Cancel. If Conn3x hasn't exited 11 minutes after Cancel, or 30 seconds after Stop now, the UI kills it. The run ends as `cancelled`.

Stopping the UI with Ctrl-C, `SIGINT` or `SIGTERM`, which is what `docker stop`, Kubernetes and systemd send, stops its runs as Stop now does, rather than wait up to 10 minutes for each one's steps: Conn3x kills them and saves the state, and the UI exits within about 30 seconds. The runs end as `failed`, as before.

The report is kept beside the plan, under `DATA/runs/ID/`, and the apply's page has a link to download it.

## History

**Runs** at the top lists every run across projects, newest first: who started it, when, the commit, the Conn3x version and how it ended. Filter by project, host and outcome. Each run's page shows who started and who approved it, and each host's steps with how it came out there.

## Drift checks

Somebody fixed a host by hand at 2am, and the state doesn't know. A drift check finds out for you. Give a project a **drift check schedule** in its settings:

- an interval, such as `1h`, `6h` or `24h`, or
- five cron fields in UTC, minute hour day month weekday, such as `0 3 * * 1-5` for 03:00 on weekdays. Each field takes `*`, numbers, ranges like `1-5`, lists like `1,15`, and steps like `*/15`.

When a check is due, the UI queues it like any other run, so one run at a time per project still holds. A check clones the ref, runs `conn3x init -input=false`, then `conn3x plan -refresh-only -detailed-exitcode -input=false`, both with `-json` and `-no-color`. Nothing is planned or applied. Exit 2 means a host no longer matches the state, and the run ends `drift`; exit 0 ends it `clean`. One exit 2 used to need a second look. Before Conn3x v0.49.0, the refresh after an apply that ran a handler set that handler's `runs` back to `false`, and the plan reported it. A handler has nothing on a host to move, so when that's all the plan found, the run ends `clean`, and the handler never shows as drifted on the run page or in the fleet view. That's the same call `conn3x drift` makes from v0.48.1. From v0.49.0 the plan doesn't report it in the first place, so the check matters only to a project on an older Conn3x. Both show in **Runs**, where the outcome filter takes `drift` and `clean`, and the host filter finds the hosts that drifted.

Set a **splay** to start each check up to that many minutes after it's due, a different delay each time, so fifty projects on `0 * * * *` don't all clone and plan at once.

Want to know now? **Check drift now** on the project page runs a check straight away, for anyone who can plan. It only looks: even in a project set to correct or converge, a check you start yourself never plans or applies.

When is a check due? One interval, or the next cron slot, after the last check started. That survives a restart: a UI that was down past a slot runs the check once when it starts, not once for every slot it missed. A project's first check comes one slot after the schedule was saved.

### Putting drift back

A check can do more than report. **When a check finds drift**, in a project's settings, has three choices:

| Choice | What happens after a check finds drift |
| --- | --- |
| **Report it** (the default) | Nothing more. The check's run says what drifted. |
| **Correct it** | The UI plans, and applies that plan only when every change in it is an in-place update of something the same plan saw drift. |
| **Converge** | The UI plans, and applies any plan with no delete or replace in it, and no handler run, the way an agent that keeps hosts converged would. |

Whichever you pick, the plan is the same plan-then-apply-that-plan a person runs, and it shows in **Runs** as started, and approved, by the schedule. Some plans always wait for a person, in either mode:

- **A delete or a replace.** The schedule never removes anything.
- **More changes than the limit.** Set **Most changes a schedule may apply** and a plan over it waits. Forty hosts drifting at once is more likely a mistake upstream than forty broken servers.
- **When correcting, anything that isn't putting back drift.** A create, or an update to something that didn't drift, means the configuration changed, and that's for a person to approve.
- **A handler that will run, or might.** Unless a site admin has said otherwise, below.

That last one deserves a word. A handler restarts a service, reloads it or runs a command, and since Conn3x v0.48.0 the plan says so with the handler's `runs`: `true` when it will run, `(known after apply)` when only the apply can tell. Either one holds the plan. So a config file drifts at 3am, the schedule plans to put it back and restart nginx, and you get a webhook saying it's waiting. You'd rather approve a restart than read about one. A handler that only records something, such as an item leaving with `on_remove = "forget"`, has no `runs` change and holds nothing.

Happy to have the restart go with the fix? A site admin can tick **A schedule may run handlers with nobody approving** in the project's settings. Then the handler hold goes away, and nothing else does: a delete still waits, the limit still counts the handler as a change, and correcting still won't touch something that didn't drift.

A plan that waits is an ordinary plan: an approver can apply it from its run page. `confirm_after` steps work as they do by hand, so a scheduled firewall change that locks Conn3x out still undoes itself.

Only a site admin can pick **Correct** or **Converge**, change the limit, or let the schedule run handlers. Each lets the schedule change hosts with nobody approving, so anyone who can push to the project's repository can then change its hosts without review.

Add a **drift webhook** to hear about it. When a check finds drift, or fails, the UI POSTs this, with a 10-second timeout:

```json
{
  "project": "web",
  "run_id": 42,
  "status": "succeeded",
  "outcome": "drift",
  "link": "/runs/42",
  "hosts": ["web1"],
  "time": "2026-11-16T03:00:41Z",
  "text": "Conn3x: web drifted on web1 (run 42)"
}
```

`link` is the run's path on the UI. Start the UI with `-public-url https://conn3x.example.com` and the payload also has `url`, the full address, and `text` ends with it. `limit` is the run's host limit, omitted when the run has none; for event-rule runs, it contains the `=host` list. `text` is a one-line summary, for chat webhooks that read a `text` field. A failed check has `"status": "failed"` and an empty `outcome`. If the webhook fails, the log says so and the run stands as it ended.

When a check corrects or converges, the webhook hears twice: once for the drift, and once for what came of it. A plan that waits has `"outcome": "waiting"`, its `run_id` is the plan's, and `text` says why it waits. An apply the schedule made has `"outcome": "corrected"` when it succeeds, or its `status` when it doesn't. A plan that found nothing to change sends nothing more.

Runs a person starts use the same payload when they need someone. A plan that finishes with changes has `"outcome": "waiting"`, its `run_id` is the plan's, and `text` names who started it; a plan with no changes sends nothing, and a plan that fails has `"status": "failed"` and an empty `outcome`. An apply a person approved posts only when it fails, with `"status": "failed"` and an empty `outcome`; a successful apply sends nothing. Plans started through the API with a token notify the same way, under the token's user.

The URL must be `http://` or `https://`. Webhook URLs often carry a token, so once saved the page shows only the host, and the log never prints it. Leave the field blank to keep the saved one, or tick **Remove the webhook**.

Rather have an email? Give the project **Drift email** addresses, comma-separated, and they get one every time the webhook would get a POST, whether or not there's a webhook. The subject is the payload's `text`, and the body adds the hosts and the run's link. Start the UI with a mail server for it:

```sh
CONN3X_UI_SMTP_PASSWORD=... ./conn3x-ui serve -smtp-addr smtp.example.com:587 -smtp-from conn3x@example.com -smtp-user conn3x
```

The UI only sends mail over STARTTLS, except to a server on loopback, such as a local relay. `-smtp-password-file` takes the password from a file instead, and the UI takes the variable out of its environment once it's read. A mail that can't be sent is logged, and the run stands as it ended.

## Runs started by events

A disk fills up at 3am. Alertmanager knows; the UI doesn't. An **event rule** closes that gap: when an alert or a signed webhook arrives, it starts a drift check of its project, and the check can report, correct or converge as a schedule's does, under the same guards.

A site admin adds rules under **Event rules** on the project page. A rule has:

- a **name**,
- the payload it **reads**: **Alertmanager alerts**, the default, or **any JSON webhook**, described below,
- an **alertname** and **labels**, `LABEL=VALUE` lines, that a firing Alertmanager alert must all have. Leave both empty and any request signed with the rule's secret starts a run,
- what the run does about drift: **reports it**, **corrects it** or **converges**,
- a **debounce**, 1 to 1440 minutes. After the rule starts a run, events in that time are folded into it, so a flood of alerts is one run.

Saving a rule shows its URL, `/hooks/<id>`, and a secret, once. The secret is sealed with the credentials key like a credential, so rules need the key too, and `rotate-key` re-seals them.

Point Alertmanager at the URL with the secret as a bearer token:

```yaml
receivers:
  - name: conn3x
    webhook_configs:
      - url: https://conn3x.example.com/hooks/3
        http_config:
          authorization:
            credentials_file: /etc/alertmanager/conn3x-hook-3
```

Anything else signs each request. Send `X-Conn3x-Timestamp`, the time in Unix seconds, a unique `X-Conn3x-Delivery` of up to 128 letters, digits, `-` and `_`, and `X-Conn3x-Signature: sha256=` followed by the hex HMAC-SHA256 of the timestamp, a dot, the delivery ID, a dot and the body, keyed with the secret:

```sh
ts=$(date +%s); id=$(uuidgen); body='{"reason":"deploy finished"}'
sig=$(printf '%s.%s.%s' "$ts" "$id" "$body" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$SECRET" -hex | cut -d' ' -f2)
curl -X POST https://conn3x.example.com/hooks/3 -H "X-Conn3x-Timestamp: $ts" \
  -H "X-Conn3x-Delivery: $id" -H "X-Conn3x-Signature: sha256=$sig" -d "$body"
```

A timestamp more than five minutes off, a delivery ID the rule has seen, a wrong secret and a rule that doesn't exist are all refused, the last two alike. The answer is JSON: `"started"` with the run's ID, `"folded"` inside the debounce, or `"no match"`. Bodies are capped at 1 MiB.

The run shows in **Runs** as started by its rule, with the event that started it on its run page, and so do the plan and apply that follow when the rule corrects or converges. The audit log records each rule added and deleted, and each run a rule started.

An alert usually says which host it's about. Give a rule a **host from label**, such as `instance`, and its run is limited to that host with `-limit =web3`, so a full disk on `web3` checks `web3` and nothing else. The `=` means that exact host, never a group that happens to share its name; it needs Conn3x v0.25.0 or later, which the image has. An older `conn3x` reads `=web3` as a name no host has, so the run finds no hosts rather than too many. An alert about a host the project doesn't have fails its run, with the reason in the log, rather than reading as no drift for a host nothing checked. With Conn3x v0.26.0 or later, a grouped alert where only some hosts are missing names them in the run's log. Drift found on the hosts that were checked still counts, and is still corrected; a run that found none fails instead, since it can't vouch for the hosts it never reached. A port after the name, as in `web3:9100`, is dropped. The value must be one host name: a glob, a list, `all` or anything else is refused. When Alertmanager groups several alerts, the run covers each of their hosts.

**Variables from labels** take `VARIABLE=LABEL` lines, such as `mount=mountpoint`, and the run gets `TF_VAR_mount` set to that label's value. The circuit's variable checks it like any input, with its type and `validation`, and the value never reaches a shell or a file path the UI builds. Grouped alerts must agree on each value, or nothing starts. For an Alertmanager rule, both settings need an alertname or labels to match, since only an alert has labels to read. A refused event gets 422 with the reason, and the plan and apply after a correcting run use the same hosts and variables.

### Any JSON webhook

GitHub, GitLab and ticket systems send their own JSON, not Alertmanager's. A rule that reads **any JSON webhook** names values in the body by dotted path instead of by label: `ref`, `repository.full_name`, `client_payload.host`.

- **Labels** become `PATH=VALUE` lines, and every one must match. A JSON rule needs at least one, so a ping or an unrelated event doesn't start a run, and it has no alertname.
- **Host from label** becomes a path, checked exactly as the label is: one host name, no `all`, no glob, no list, and the run gets `-limit =host`.
- **Variables from labels** become `VARIABLE=PATH` lines, with the same checks: a value of at most 1,024 characters, no control characters, passed as `TF_VAR_VARIABLE`.

Only strings, numbers and bools compare. A number compares as it's written in the body, so `repository.id=1296269` matches `1296269` but not `1.296269e6`; a bool is `true` or `false`. An object, a list, `null` and a path that isn't there never match, and read as empty for a host or a variable, which refuses the event. A path is keys joined by dots, each of letters, digits, `-` and `_`. That means a key with a dot or any other character in it can't be named, and neither can a list element: `commits.0` reads a key called `0`, never the first commit. Nothing is evaluated. There's no JSONPath, no wildcard and no template.

A JSON rule takes signed requests only. A bearer token proves the sender knows the secret but says nothing about the body, and a JSON body picks hosts and values, so a bearer token to a JSON rule gets 401.

A repository webhook can call a JSON rule straight, as [below](#a-github-webhook-straight-to-a-rule). Or a GitHub Actions step can sign the conn3x-ui way and send the event itself, as here for a push to `main` of `acme/infra`, with the secret in `CONN3X_HOOK_SECRET`:

```yaml
on:
  push:
    branches: [main]
jobs:
  drift:
    runs-on: ubuntu-latest
    steps:
      - env:
          SECRET: ${{ secrets.CONN3X_HOOK_SECRET }}
          EVENT: ${{ github.event_path }}
        run: |
          ts=$(date +%s); id="gh-${{ github.run_id }}-${{ github.run_attempt }}"
          sig=$( { printf '%s.%s.' "$ts" "$id"; cat "$EVENT"; } | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$SECRET" -hex | cut -d' ' -f2)
          curl -fsS -X POST https://conn3x.example.com/hooks/4 -H "X-Conn3x-Timestamp: $ts" \
            -H "X-Conn3x-Delivery: $id" -H "X-Conn3x-Signature: sha256=$sig" --data-binary @"$EVENT"
```

The rule reads **any JSON webhook** and matches:

```
ref=refs/heads/main
repository.full_name=acme/infra
```

A push to another branch gets `"no match"`. For a ticket that names a host, such as `{"action":"rebuild","client_payload":{"host":"web3","version":"1.4.2"}}`, match `action=rebuild`, take the host from `client_payload.host` and set `app_version=client_payload.version`.

#### A GitHub webhook straight to a rule

Set a JSON rule's **signed with** to **GitHub's webhook signature** and you can skip the workflow: GitHub calls the rule itself. In the repository, under **Settings**, **Webhooks**, **Add webhook**:

- **Payload URL**: the rule's URL, such as `https://conn3x.example.com/hooks/4`.
- **Content type**: `application/json`. The rule reads JSON, and the form-encoded kind isn't.
- **Secret**: the secret the UI showed when you saved the rule, exactly as shown.
- **Which events**: just the ones the rule is for, such as **Just the push event**.

The rule checks `X-Hub-Signature-256`, the HMAC-SHA256 of the exact body bytes keyed with that secret, in constant time. A missing, malformed or wrong signature gets 401, and so does a request signed the conn3x-ui way or with a bearer token: a rule takes its own signature and no other, and a rule on the conn3x-ui signature, the default, refuses GitHub's. Only a JSON rule takes GitHub's signature, and only a site admin sets it, when adding the rule.

GitHub's signature covers the body and nothing else: no time, and not `X-GitHub-Delivery`. So replay protection rests on what the rule has already seen. It refuses a delivery ID it has had before with 409, and a body it has had before, under any ID, since a captured delivery could be sent again with a new one. A GitHub rule keeps both for as long as it exists, not the day a conn3x-ui rule keeps, because there's no timestamp to make old requests expire. Deleting the rule forgets them. That also means **Redeliver** in GitHub gets 409 for a delivery the rule already took, and two events with byte-for-byte the same body start one run. A ping has no `ref`, so with `ref=refs/heads/main` among the rule's matches it gets `"no match"`.

GitLab's `X-Gitlab-Token` is the secret itself, not a signature over the body, so it can't call a rule straight; sign from a pipeline job the conn3x-ui way instead.

Not yet: keeping parts of an event out of the run page, and list elements in paths.

## The fleet store

"Which hosts run Rocky Linux 10?" and "what changed on db3 last Tuesday?" shouldn't mean reading run logs. The UI keeps the answers as runs finish:

- **Step results.** Every step an apply ran on every host, with its outcome and how long it took, and every step a drift check or plan found drifted.
- **Facts.** The latest of what each project's `conn3x_host`, `conn3x_packages` and `conn3x_services` data sources read about each host, from every plan and drift check. How a fact was read, such as the `ssh` block, isn't kept, and neither is anything the plan marks sensitive.

**Hosts**, in the menu, shows the same thing in the browser: every host the store knows, filtered by facts such as `os_id:rocky packages:openssl`, and for each host its facts by project and the latest 200 steps applied or found drifted there, each linked to its run.

Ask it over a read-only JSON API, as yourself; you see only the projects you can view. For a script, make an **API token** on your **Account** page: name it, give it 1 to 365 days, and copy it, since it's shown once. Send it as a bearer token:

```sh
H="Authorization: Bearer $CONN3X_UI_TOKEN"
# Hosts that run Rocky Linux and have openssl installed
curl -H "$H" 'https://conn3x.example.com/api/v1/hosts?fact=os_id:rocky&fact=packages:openssl'
# What was applied to db3, or drifted there, since Tuesday
curl -H "$H" 'https://conn3x.example.com/api/v1/hosts/db3/changes?since=2026-11-10'
# Steps of the hardening circuit that failed
curl -H "$H" 'https://conn3x.example.com/api/v1/steps?circuit=hardening&outcome=failed'
```

A token works on `/api/` and nothing else. It has your roles, so when they change, so does what it sees. Disable a user and their tokens stop working with their sign-in. A new password, whether an admin resets it or the user changes it, revokes all their tokens too, so resetting a taken-over account closes every way in. For an OIDC user, a token keeps working after they're removed at the identity provider, until it expires or you disable them here: the UI only asks the provider at sign-in. The UI keeps only each token's SHA-256 hash, and the Account page shows when each was last used. Tokens start `c3ui_`, so a secret scanner can spot one in a commit. Making and revoking one go in the audit log.

A `fact=name:value` matches a fact's value, or one key of a map, which is how `packages:openssl` finds a package. Results come newest first, at most 1,000 at a time, with `"truncated": true` when there are more. Step results are kept for 90 days, `-fleet-retention` to change it; the latest facts per host are kept for good.

The facts are what the circuits read: for a package list, the project's circuit needs a `data "conn3x_packages"` with `for_each` over its hosts.

### Starting runs from CI

A pipeline that merges to main can start a plan and link to it, and a release script can check for drift after a deploy. Make the token with the **run** scope. A **read** token, the default and what every token made before this was, gets 405 on any `POST`.

```sh
# A plan, with values for the variables the project's plans may take and an optional host limit
curl -X POST -H "$H" -d '{"variables": {"app_version": "1.4.2"}, "limit": "web*"}' https://conn3x.example.com/api/v1/projects/3/plan
# A drift check, which only looks
curl -X POST -H "$H" https://conn3x.example.com/api/v1/projects/3/drift
```

Each answers `201` with `{"run_id": 42, "url": "/runs/42"}`, a full URL when the UI has `-public-url`. The body is optional; `variables` are held to the project's list and `limit` is validated against the same Conn3x host pattern rules as the plan form (blank or omitted runs every host), so a name not on the list, a variable value with a newline, or an invalid `limit` returns `400` and starts nothing. Drift checks ignore any body and take no limit, and applying a plan keeps the plan's original limit.

A run token acts as you, with your role on each project when it's used: it starts a plan or a drift check only where you're a planner or above, so a viewer's token can't, and if your role is taken away or your account disabled, so is the token's. Pick a project under **Run on** and the token starts runs there and nowhere else, even where you're a planner; that's the safer choice for a pipeline that only deploys one thing. It still reads the API as you. There's no route that applies: a plan a token starts waits for someone with the right role to approve it here, as any plan does. The audit log has who made each token and with what scope, and each run a token starts, naming the token and the user it acts for.

### Polling a run from CI

Use the `run_id` returned when you start a plan or drift check. A **read** or **run** token can poll a run wherever its creator can view the project. A run that doesn't exist or isn't visible returns 404.

```sh
# In a bounded CI polling loop, check whether the stored run has finished.
curl -fsS -H "$H" "https://conn3x.example.com/api/v1/runs/$RUN_ID" |
  jq '{status, outcome, limit, changes, started_at, finished_at, url}'
```

The run page and API use the same statuses: `queued`, `running`, `succeeded`, `failed`, and `cancelled`. A finished drift check can also have an `outcome` of `drift` or `clean`. A successful plan isn't an approval or an apply. `limit` is included when the run has a host limit (such as `"web*"`) and omitted for unlimited runs. Timestamps are null until set. `changes` is absent while the run is queued or running, or when it finished without a summary. An explicit `{"add":0,"change":0,"destroy":0,"import":0}` means a summary was recorded with those counts.

## Trust model

Every run executes a project's circuit on this server. A circuit can run commands on the machine that plans it, for example through an `external` data source, so what those commands can reach matters.

**On Linux, each run is sandboxed with [Landlock](https://landlock.io).** conn3x, and everything it starts, can write only in the run's own temporary directory, which holds its checkout, and read only the system's programs and libraries, the parts of `/etc` that name hosts, users, certificates and time zones, that run's credential files, and `~/.ssh` and the Terraform CLI settings in the home directory. The UI's database, its credentials key, saved plans and other runs are out of reach, as is signalling the UI itself. Network access is unchanged, so runs reach hosts and cloud APIs as before. It needs a kernel with Landlock turned on, 5.13 or later. The container image has been tested with it under Podman's default seccomp profile.

`-sandbox` picks the mode. `auto`, the default, sandboxes runs when the kernel can and says at start which it is. `on` refuses to start without it, and `off` turns it off. A project that sets `TF_PLUGIN_CACHE_DIR` gets write access to that directory too.

Without the sandbox (`-sandbox=off`, macOS, or an older kernel), a run executes as the user the UI runs as, can read the UI's database and its credentials key, and so:

- **Anyone who can push to a project's repository can run commands here**, and through them read every project's credentials, not only that project's. It's the same with other tools that plan infrastructure code from Git. Give push access only to people you'd trust with this server.

Either way:

- **Only a site admin can change what a run executes:** a project's Git URL, its Conn3x binary, its environment variables and the variables a plan may take. A project admin can't, and the form shows them read-only.
- **A planner's values can only ever be `TF_VAR_<listed name>`.** The list is a site admin's; the run gets nothing else from the Plan form, so a planner can't set `PATH`, `LD_PRELOAD` or a `TF_` setting this way. A variable is only an input to the configuration, which the repository decides how to use. If yours puts one into a command, such as a `local-exec`, give it a `validation` block that allows only what the command expects.
- **An API token is read-only unless it's made with the run scope**, and then it can only start plans and drift checks, as the person who made it, where they're a planner now. It can't apply, change a project or reach anything outside `/api/`. Bind it to one project to limit what a leaked one can start. Requests with a token never read the session cookie, which is why they need no CSRF token; a request with a session cookie and no token needs one, as every form does.
- **`/metrics` is off unless the UI starts with `-metrics`**, and then only a site admin's API token reads it, since it names every project. `/healthz` takes no sign-in and only ever says `ok` or that it's unavailable.
- **Only a site admin can add or delete an event rule.** A rule lets whoever holds its secret start runs of its project, and correct or converge with nobody approving. `/hooks/` is the one path that takes no session, so put the UI behind TLS before you give a rule's URL to anything.
- **No credential can be named for a variable that changes how a run's programs start**, such as `PATH`, `LD_PRELOAD`, `GIT_SSH_COMMAND` or anything starting `TF_` or `CONN3X_`. They're refused when a credential is saved and again when a run starts.
- **A run can still read what the system lets anyone read**, such as `/etc`, and use the network as this server can. Keep cloud metadata endpoints and internal services behind their own auth, as for any CI runner.

Roles keep people from seeing or changing projects they have no part in. With the sandbox, one project's run can't read another's credentials either.

## Users and roles

Everyone signs in with their own account. A site admin makes them under **Users**: a name, and a password you type or leave blank for a generated one, shown once. Pass it on, and they can change it under their name at the top. From the same page a site admin resets a password or disables an account. Either one signs that person out everywhere, and a disabled account can't sign in. Nobody can disable themselves or drop their own admin, so the last admin can't lock everyone out.

Nobody sees a project until they have a role on it. A project admin gives roles under **Roles** on the project's page. Each role can do what the one above it can, and more:

| Role | Can |
| --- | --- |
| viewer | See the project, its runs, their output and reports, and the history |
| planner | Start a plan, and cancel a plan or drift check |
| approver | Apply a plan someone else made, and cancel an apply |
| admin | Edit and delete the project, its credentials, its drift schedule and its roles, and apply any plan, their own included |

A **site admin** is admin on every project, creates projects, manages users and reads the audit log.

Four eyes on every apply, then: a plan made by a planner needs an approver or an admin to apply it, and an approver can't apply their own. Tick **Planners may apply their own plans** in a project's settings and planners and approvers can. An admin may always apply their own, so a lab with one admin still works.

The server checks the role on every page and button, not just the browser. A button you can't use isn't shown, and posting it anyway gets a 403 that says which role you'd need.

## Single sign-on with OIDC

Rather your people signed in with the accounts they already have? Point the UI at one OpenID Connect provider:

```sh
(umask 077; printf '%s' 'CLIENT_SECRET' > oidc-secret)
./conn3x-ui serve -listen 127.0.0.1:8080 -data ./data \
  -oidc-issuer https://sso.example.com/realms/ops \
  -oidc-client-id conn3x-ui \
  -oidc-client-secret-file oidc-secret \
  -oidc-redirect-url https://conn3x.example.com/login/oidc/callback
```

The sign-in page gets a **Sign in with single sign-on** button. The UI reads the provider's `/.well-known/openid-configuration` when it starts, so the provider has to be up then.

- `-oidc-redirect-url` is this UI's address plus `/login/oidc/callback`. Register exactly that with the provider.
- The client secret comes from `-oidc-client-secret-file`, or from `CONN3X_UI_OIDC_CLIENT_SECRET`, which the UI takes out of its environment once read, as it does the key. A public client, with no secret, works too: every sign-in uses PKCE.
- The UI asks for the scopes `openid email profile`.
- `-oidc-email-domain example.com` lets in only people whose email is in that domain and marked verified by the provider.

Each sign-in uses the authorization code flow with PKCE (S256), a `state` and a `nonce`, carried to the callback in a signed, HttpOnly cookie that lasts 10 minutes. The ID token's signature is checked against the provider's published keys, along with its issuer, audience, expiry and nonce. The UI keeps no token, and logs none.

The first time someone signs in, the UI makes them a user, named from their `preferred_username` or email, with no roles and no site admin. A site admin gives them roles as for anyone else; the user list marks them **OIDC**. The user is tied to the provider's issuer and subject, never their email or name, so a new account with an old colleague's email is a new user. If the name is taken, a short hash goes on the end.

### Keycloak

In your realm, create a client:

1. **Client ID** `conn3x-ui`, **Client authentication** on, **Standard flow** only.
2. **Valid redirect URIs**: `https://conn3x.example.com/login/oidc/callback`.
3. Copy the secret from **Credentials**.

The issuer is `https://KEYCLOAK/realms/REALM`. Set the client's **PKCE Method** to `S256` and Keycloak refuses any sign-in to it without PKCE.

### Entra ID

Under **App registrations**, register an app:

1. **Supported account types**: this organizational directory only.
2. **Redirect URI**: platform **Web**, `https://conn3x.example.com/login/oidc/callback`.
3. Under **Certificates & secrets**, make a client secret and copy its value.

The issuer is `https://login.microsoftonline.com/TENANT_ID/v2.0` and the client ID is the app's **Application (client) ID**. A single-tenant app already keeps out anyone outside your directory, and Entra doesn't say whether an email is verified, so leave `-oidc-email-domain` off.

### Roles from groups

Let your provider's groups decide who can do what, so joining or leaving a team in one place is enough:

```sh
./conn3x-ui serve ... \
  -oidc-admin-group conn3x-admins \
  -oidc-role 'platform=web:approver' \
  -oidc-role 'developers=web:planner' \
  -oidc-role 'developers=db:viewer'
```

`-oidc-admin-group` makes its members site admins. Each `-oidc-role GROUP=PROJECT:ROLE` gives the group's members that role on the project, by the project's name; a project that doesn't exist yet is skipped until it does. Both are checked at every OIDC sign-in, so somebody who leaves a group loses what it gave them the next time they sign in, not before.

- **The highest role wins.** In `platform` and `developers`, you're an approver on `web`.
- **A role set by hand stays yours.** Groups never change or remove a role an admin gave under the project's roles, and giving someone a role by hand takes it over from their groups. The project page marks the ones that came from groups.
- **The last site admin stays one.** If leaving the admin group would leave nobody who can sign in as a site admin, the UI keeps them one and says so in the audit log.

The groups come from the ID token's `groups` claim; `-oidc-groups-claim` names another. Your provider has to put it there. In Keycloak, add a **Group Membership** mapper to the client with the token claim name `groups`, and turn **Full group path** off so the names match. Entra ID puts group object IDs in the claim once you add a groups claim under **Token configuration**, so use those IDs as the group names. Every change a sign-in makes is in the audit log.

### Turning off passwords

Once single sign-on works, you can turn off password sign-in with `-no-password-sign-in`. It won't lock you out: the UI refuses to start with it until a site admin who isn't disabled signs in with OIDC. So sign in with OIDC once, make that user a site admin under **Users** while signed in as `admin`, then restart with the flag. Starting with it signs out every session that was opened with a password, and the audit log says how many. From then on every admin signs in with OIDC, and nobody can drop their own admin, so one is always left.

## Sign in with GitHub

If your people already live in a GitHub organisation, they can sign in with that, on github.com or a GitHub Enterprise Server. Create an OAuth app in the organisation's settings (**Developer settings**, **OAuth Apps**), with the callback URL `https://HOST/login/github/callback`, and start the UI with it:

```sh
(umask 077; printf '%s' 'CLIENT_SECRET' > github-secret)
./conn3x-ui serve -listen 127.0.0.1:8080 -data ./data \
  -github-client-id Iv1.0123456789abcdef \
  -github-client-secret-file github-secret \
  -github-redirect-url https://conn3x.example.com/login/github/callback \
  -github-org acme \
  -github-admin-team 4185301 \
  -github-role '4185302=web:approver' \
  -github-role '4185303=web:planner'
```

The sign-in page gets a **Sign in with GitHub** button.

- **`-github-org` is required.** Anyone can have a GitHub account, so only the organisation's active members get in. Someone invited but not yet accepted doesn't, and the audit log says why.
- **Teams are named by numeric ID, not slug.** Any org member can create a team unless an owner turns that off, and a slug is free again once its team is renamed or deleted, so a slug could be claimed by someone who wants the role it grants. An ID can't. Find one with `gh api orgs/acme/teams/platform --jq .id`.
- **Teams work like OIDC groups.** `-github-admin-team` and each `-github-role TEAM_ID=PROJECT:ROLE` name teams in `-github-org`, are checked at every sign-in, and follow the same rules as `-oidc-admin-group` and `-oidc-role` above: the highest role wins, hand-set roles stay, and the last site admin stays one.
- **Users are tied to their GitHub ID,** not their login, so a renamed or reused login can't take over an account. A new user is named from their login.
- **GitHub Enterprise Server:** add `-github-url https://github.example.com`. The API is then `/api/v3` there.
- **What it reads.** The UI asks for the `read:org` scope, and reads the user, their membership in the organisation and their teams, once per sign-in. It keeps no token and logs none. The client secret comes from `-github-client-secret-file` or `CONN3X_UI_GITHUB_CLIENT_SECRET`, taken out of the environment once read.

GitHub and OIDC can both be on. `-no-password-sign-in` then needs a site admin who signs in with either.

## Audit log

Who did what, and when. **Audit**, for site admins, lists it newest first, 50 to a page, filtered by user and project. It records:

- sign-in, sign-out, and failed sign-ins, with why: a wrong password, a disabled account, or a name nobody has. That last one doesn't keep the name, in case it was a password typed in the wrong box.
- sign-ins with OIDC and the issuer, and failed ones with why, such as a state or nonce that doesn't match or an expired ID token. Never a code or a token.
- users created, by an admin or at a first OIDC sign-in, passwords reset or changed, site admin and disabled changes, and roles given or taken away.
- projects created, edited and deleted; drift schedule changes, changes to the variables a plan may take, and webhook changes by host only.
- credentials set or deleted, by name, and the key rotated, by count.
- plans, with the run and any variables given at plan time and their values, applies and cancels, with the run, drift checks somebody started, and schedule mode changes.
- downloads of the log itself.

No password or credential value is ever in it. An entry keeps the user's and project's names as they were, so it still reads right after either is gone. The table is append-only: the database refuses to change or delete an entry.

To keep it somewhere else, such as a SIEM, download it from the page: **JSON lines** or **CSV**, every entry the filters match, oldest first. `GET /audit/export?format=jsonl&after=ID` returns only what's newer than entry `ID`, so a job can pull what's new each night. In the CSV, a cell that starts with `=`, `+`, `-` or `@` gets a `'` in front, so a spreadsheet doesn't run a name or detail as a formula.

## Monitoring

You'll want to know when drift checks start failing or the run queue backs up before somebody opens the page and notices. Two endpoints help.

**`GET /healthz`** answers `200 ok` while the UI can query its database, and `503` when it can't. It takes no sign-in and says nothing else, no version and no error, so point a load balancer or an uptime check at it.

**`GET /metrics`** serves Prometheus metrics. It's off until you start the UI with `-metrics`; until then it's a `404`. The metrics name every project, so only a site admin's API token reads them: make one on your **Account** page, read scope is enough, and send it as a bearer token. Any other user's token gets `403`, no token or a revoked one `401`, and a signed-in browser gets nothing, since this path never reads the session cookie. If the admin who made the token stops being one, the token stops working here.

```yaml
scrape_configs:
  - job_name: conn3x-ui
    scheme: https
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/conn3x-ui-token
    static_configs:
      - targets: ["conn3x.example.com"]
```

| Metric | Type | What it is |
|---|---|---|
| `conn3x_ui_runs_total{project,kind,result}` | counter | Finished runs. `kind` is `plan`, `apply` or `drift`; `result` is `success`, `failed` or `cancelled`. |
| `conn3x_ui_run_duration_seconds_sum`, `_count{project,kind}` | summary | Time finished runs took, start to finish, in whole seconds. |
| `conn3x_ui_runs_queued`, `conn3x_ui_runs_running` | gauge | Runs waiting to start, and running now. |
| `conn3x_ui_drift_hosts{project}` | gauge | Hosts the project's latest finished drift check found drifted. Absent until it has one. |
| `conn3x_ui_approvals_waiting{project}` | gauge | `1` when the project's newest plan would change a host and waits for an approver. |
| `conn3x_ui_event_requests_total{project,rule,result}` | counter | Requests to event rules since the UI started: `started`, `folded`, `no_match`, `refused` or `error`. A request for a rule that doesn't exist counts with an empty `project` and `rule`. |
| `conn3x_ui_build_info{version}` | gauge | Always `1`. |

Everything but the event requests is read from the database at each scrape, so the numbers are the history page's, and they survive a restart. The event request counts live in memory and start again at zero, and with [more than one instance](#more-than-one-instance) each one counts only its own share. Deleting a project takes its runs and so its series with it.

Two alerts to start from:

```yaml
groups:
  - name: conn3x-ui
    rules:
      - alert: Conn3xDriftFound
        expr: conn3x_ui_drift_hosts > 0
        labels:
          severity: warning
        annotations:
          summary: "{{ $labels.project }}: {{ $value }} hosts drifted at the last check"
      - alert: Conn3xRunsFailing
        expr: increase(conn3x_ui_runs_total{result="failed"}[1h]) > 0
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "{{ $labels.project }}: {{ $labels.kind }} runs failed in the last hour"
```

## Not here yet

The rest of the design, in the order it's planned:

- Sign-in providers beyond one OIDC provider and GitHub: [#892](https://github.com/conn3xorg/conn3x/issues/892). Local accounts, OIDC sign-in, GitHub sign-in, roles per person, per OIDC group and per GitHub team, and the audit log and its export are in.

Credentials are in, with the key from a file, a variable or a command such as a KMS decrypt, a key check at start, and rotation.

Until then, treat it as a lab tool: runs on the UI's own host.

## Developing

```sh
go vet ./... && test -z "$(gofmt -l .)" && go test -race ./...
```

To run the store's tests against PostgreSQL as well, set `CONN3X_UI_TEST_POSTGRES` to a database's URL; each test makes a schema of its own there and drops it after:

```sh
CONN3X_UI_TEST_POSTGRES='postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable' go test ./internal/store/
```

The tests use the test binary as a fake `conn3x` and serve a bare Git repository over HTTP, so they need only Go and `git`. Set `CONN3X_BIN` to a real `conn3x` to also plan and apply a real configuration against an in-memory `http` backend.

## License

[MPL-2.0](LICENSE), like Conn3x.
