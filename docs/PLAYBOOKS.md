# Analyst playbooks: what to do with a finding

[Монгол](PLAYBOOKS.mn.md) · [← README](../README.md)

Every finding carries a `recommendation`: one sentence chosen by its category ([TOOLS.md](TOOLS.md)). This page takes the same categories and turns each sentence into a short routine. It is the author's working practice, not a standard, and a finding is always a lead for review, not a verdict.

## How to use a playbook

1. Read the finding in `summary.txt`: its message, its detail and the report section it names. Open `TATAR_Report_<HOST>_<stamp>.txt` at that section to see the evidence itself.
2. Follow the playbook for its category below. Work on a copy of the evidence folder.
3. Widen the question before you decide: has this fingerprint been seen on other hosts (`tools/tatar-aggregate.py`), did it exist in an earlier scan (`tools/tatar-diff.py`), what else happened at the same time (`tools/tatar-timeline.py`)?
4. Record your answer with `tools/tatar-review.py` (`good`, `suspicious` or `bad`) so it carries over to later scans.
5. Read `tatar.log` before you call a host clean: it lists what was not collected.

Escalate when the same finding is on more than one host, when the file or entry appeared inside the time window you are investigating, or when the owner cannot explain it. Close a lead as `good` only when you know why it is there.

## Windows and Linux

### process
1. Note the image path, the signature, the parent process and the network connections shown in the finding.
2. Hash the binary (on Windows `binary_hashes.txt` lists the hashes of running binaries) and look the hash up in your own sources before ending the process.
3. Check whether the same fingerprint is on other hosts. An unsigned binary in a user-writable folder with an unknown parent and an outbound connection is a reason to escalate.

### persistence
1. Find who created the entry and when, from the report section and from `timeline.csv` around that time.
2. Hash what it launches and compare it with a known-good build.
3. Record the entry before you remove anything; removing it destroys the evidence of when it ran.

### privesc
1. Confirm that a standard user can write to the path or the setting named in the finding.
2. Fix the permissions or quote the path, then scan again and confirm the finding is gone.
3. Escalate when the path belongs to a service that runs with high privileges and the file was written recently.

### lateral
1. Identify the source host and the account from the matching logon events at the same time.
2. Look for the same tool or artifact on other hosts with `tools/tatar-aggregate.py`.
3. Escalate when two or more hosts show it.

### rmm
1. Ask the owner whether this remote-management tool is approved.
2. If it is not, record when and by which account it was installed, using the connection history in the finding, before you remove it.
3. An unapproved remote-access tool with a connection trace is a reason to escalate.

### useractivity
1. Ask the user whether they ran it.
2. Check where the file came from and when it first appeared (see `motw` below).
3. A command typed into the Run dialog that hides a window deserves a second opinion before you close it.

### obfscan
1. Copy the script to a safe place and decode it without running it.
2. Look for download commands, encoded payloads and the address they point to.
3. Record the file hash and where the file came from before you delete anything.

### indicators
1. Hash the file and check where it came from and when it was created.
2. Compare it with your allowlist before you treat it as hostile; installers and updaters also write to temp folders.
3. A double extension such as `.pdf.exe` is a classic disguise; treat it as high interest until explained.

### motw
1. Check where the download came from.
2. Check whether it was opened or run afterwards (`useractivity` and `prefetch` on Windows).
3. A downloaded executable that was then run is worth more attention than a document that was only saved.

### drivers
1. Hash the driver and compare it, on your own machine, with a known-vulnerable driver list such as LOLDrivers; `binary_hashes.txt` holds every running and auto-start driver.
2. Find the service that loads it, who installed it and when (the service key, the install log, the timeline).
3. A driver loading from a user or temp folder, a known-vulnerable signed driver, or signing turned off without a reason: escalate and treat the host as compromised at kernel level.

### network
1. Compare the entry with what this host is meant to use; a hosts-file override or a changed resolver can redirect traffic.
2. Read `hosts.txt`, `dns_cache.txt` and `ipconfig.txt` together.
3. Escalate when an entry names a login, update or banking address that the owner did not add.
4. A mining pool, a file-drop site, a tunnel endpoint or Tor in the DNS cache or the connections: find the process that talks to it (`external_ips.txt` and the process list) and when it started; a browser visit leaves the same name, a miner or a stealer leaves a process.

### sessions
1. List the source addresses and the target accounts in the logon events.
2. Check whether any attempt later succeeded.
3. Escalate on a success that follows many failures from one address.

### users
1. Confirm the account is expected, who created it and when.
2. Set a password or disable the account if it is not needed.
3. A new administrator you did not create is a reason to escalate.

### eventlogs
1. Check whether the log was cleared or stopped on purpose.
2. Compare it with a copy forwarded to a collector, if one exists.
3. A cleared security log (1102) or any other cleared log (104) is high interest on its own; look at what happened just before the clearing time.
4. A service installed that runs a shell (7045) is how remote execution tools and loaders start; find the account and the source host from the logon events at the same time.
5. On a domain controller, DCSync (4662) or Zerologon (4742 by ANONYMOUS LOGON) means the domain's passwords are to be treated as known: reset krbtgt twice and the accounts named. Kerberoasting or AS-REP roasting names the accounts whose passwords can be cracked offline; change them.
6. Password spraying or failed SQL Server logons: find whether any of the accounts then logged on successfully from the same address (4624), and block the address.

### firewall (Windows)
1. A Defender detection: open `EventLogs\evt_defender_detections.csv` and note the threat, the path and the action Defender took.
2. A quarantine does not undo what ran before it: find how the file arrived (download, mail, USB) and whether it was run.
3. Real-time protection off or an exclusion on a user folder: find who changed it and when, and turn it back.

### ioc
1. A match from your own indicator list: confirm it is not a coincidence.
2. Search the other hosts for the same indicator.
3. Keep the feed version you matched against, so the result can be repeated.

### other categories
Review the evidence section named in the finding and confirm with the owner whether it is expected.

## Linux only

### suid
1. Verify the file against the package manager.
2. Confirm it is meant to carry the setuid bit.
3. A setuid file in a user-writable path that no package owns is a reason to escalate.

### sshkeys
1. Confirm each key belongs to a known person or system.
2. Check when `authorized_keys` last changed.
3. A key nobody can name is a reason to escalate.

### bashhistory
1. Read the surrounding commands and timestamps for downloads, credential use and cleanup.
2. Remember that history is the user's own record and can be edited or turned off.

### kernelmods
1. Find which package owns the module (`dpkg -S`, `rpm -qf` on its file) and whether it is meant to be loaded.
2. Compare its file with the vendor build before unloading anything; unloading destroys the state you are looking at.
3. A force-loaded module, or a loaded module with no file under `/lib/modules` that nobody installed: escalate.

### context
1. Confirm whether this host is meant to run containers or is inside one.
2. Review the mounted paths and the privileges.
3. Read the other findings from this host as findings about the container, not about the physical machine.

## Incident on a container or pod

Not a finding category: a recipe for when the alert is about one container. The collector
lists the containers on a host and flags the ones that can reach it (privileged, the host's PID
namespace, the host's / or the Docker socket mounted), but does not look inside each one, and a pod that restarts takes its
evidence with it, so collect first and contain afterwards. Every command below only reads.

1. Run the collector on the node that hosts the container, not inside the container. Container
   processes are host processes, so their command lines, connections and files in `/tmp` show
   up there, and a run inside the container sees only the container.

   ```sh
   sudo ./tatar-linux.sh --all --output /media/usb --caseid IR-001
   ```

2. Before anyone restarts or deletes it, record the container. In `docker inspect`, look at
   `Privileged`, `CapAdd`, `HostConfig.PidMode` and `NetworkMode`, and `Mounts` (a mounted
   `/var/run/docker.sock` or host `/` is full control of the host). In `docker diff`, an `A`
   line is a file added since the image, `C` one changed: a new executable is the lead.

   ```sh
   docker inspect <id> > inspect.json
   docker diff <id> > diff.txt
   docker logs --timestamps <id> > container.log 2>&1
   docker top <id> > top.txt
   docker export <id> > filesystem.tar
   ```

   On a node with containerd and no Docker, `crictl inspect <id>` and `crictl logs <id>` give
   the same record.

3. On Kubernetes, also record the pod and what happened around it. `--previous` gives the log
   of the container that ran before the last restart, which is often the one that matters.

   ```sh
   kubectl get pod <pod> -n <ns> -o yaml > pod.yaml
   kubectl describe pod <pod> -n <ns> > describe.txt
   kubectl logs <pod> -n <ns> --all-containers --previous > previous.log
   kubectl get events -n <ns> --sort-by=.lastTimestamp > events.txt
   ```

   If the API server writes an audit log, take the lines for the pod's service account and
   namespace from the time of the alert.

4. Hash what you collected (`sha256sum *`) and keep it with the collector's output. Only then
   contain: isolate the pod with a network policy or cordon the node, rather than deleting it.

5. Afterwards, find how the container got what it used: a privileged pod, a host mount, a broad
   service account. A posture scan of the cluster (Tatar-Kuber, or the scanners it runs) answers
   that across every workload, not only this one.
