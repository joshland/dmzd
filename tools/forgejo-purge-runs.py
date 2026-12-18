#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Delete the Actions run history of ONE repository below a run number, on the Forgejo host.

Run it ON THE FORGEJO HOST as a user that can read app.ini and the data directory (usually the `git`/`forgejo` user). It changes only the runs of the
repository named by --repo whose run number (the `#N` in the Actions list) is below --before. Other repositories, and runs >= --before, are not touched.

    python3 forgejo-purge-runs.py --app-ini /etc/forgejo/app.ini --repo Firewallers/dmzd --before 145                       # dry run: counts only
    python3 forgejo-purge-runs.py ... --before 145 --archive /srv/archive/dmzd-runs --backup-dir /srv/backup --forgejo-stopped --apply

What it removes: the rows of action_run, action_run_job, action_task, action_task_step, action_task_output, action_artifact (and action_task_step_summary where
that table exists) that belong to those runs,
plus the job log files and artifact files they point to. What it keeps: commits, commit statuses, releases, packages, everything outside Actions.

Safety, in order:
  * dry run unless --apply; --apply needs --backup-dir and --forgejo-stopped (stop Forgejo first: systemctl stop forgejo; start it again afterwards);
  * refuses when any run of the repository is waiting, running or blocked;
  * the database is backed up first (sqlite: a file copy; postgres: pg_dump -Fc), the deletes run in ONE transaction;
  * --archive DIR first copies the log and artifact files of those runs and a dated runs-<time>.tsv into DIR (the files, not the rows);
    tools/forgejo-run-index.py then maps each run number to its log files from the backups;
  * files are deleted only after the transaction committed, and only below the Forgejo data directory.

Supports DB_TYPE sqlite3 and postgres (psql and pg_dump on PATH; HOST may be a unix socket directory, then run as the database user's OS account). MySQL: not
supported, the script stops. Table and column names are those of Forgejo 7 to 11 and Gitea 1.22 (checked against the schema when the script starts: it stops
if one is missing, and lists other tables that carry run, job or task ids). The postgres path is untested. Forgejo and runner versions differ: read the dry run before --apply.
"""
import argparse
import configparser
import csv
import os
import shutil
import sqlite3
import subprocess
import sys
import time

TABLES = ["action_task_output", "action_task_step", "action_task", "action_artifact", "action_run_job", "action_run"]
NEEDED = {"action_run": ["id", "repo_id", "index", "status"], "action_run_job": ["id", "run_id"], "action_task": ["id", "job_id", "log_filename"],
          "action_task_step": ["task_id"], "action_task_output": ["task_id"], "action_artifact": ["run_id", "storage_path"]}
OPTIONAL = {"action_task_step_summary": "task_id"}  # newer Forgejo: per-task data, deleted by task_id when the table exists (seen on Forgejo 17.0.1)
BUSY = (5, 6, 7)  # waiting, running, blocked


def die(msg):
    print("error:", msg, file=sys.stderr)
    sys.exit(1)


class Db:
    def __init__(self, ini):
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        cp.optionxform = str
        try:
            with open(ini, encoding="utf-8") as fh:
                text = fh.read()
        except OSError as ex:
            die(f"cannot read {ini}: {ex}")
        cp.read_string("[_global]\n" + text)  # app.ini starts with keys that belong to no section (APP_NAME, RUN_USER, WORK_PATH)
        d = cp["database"] if "database" in cp else die("no [database] in app.ini")
        self.kind = d.get("DB_TYPE", "").strip().lower()
        self.cp, self.d = cp, d
        if self.kind in ("sqlite3", "sqlite"):
            self.kind = "sqlite"
            self.path = d.get("PATH") or die("sqlite3 without PATH in [database]")
        elif self.kind in ("postgres", "postgresql"):
            self.kind = "postgres"
        else:
            die(f"DB_TYPE {self.kind!r} is not supported by this script")
        work = cp["_global"].get("WORK_PATH")
        self.data = (cp["server"].get("APP_DATA_PATH") if "server" in cp else None) or (os.path.join(work, "data") if work else None) \
            or os.path.join(os.path.dirname(os.path.abspath(ini)), "..", "data")
        self.data = os.path.realpath(self.data)

    def env(self):
        e = dict(os.environ)
        if self.d.get("PASSWD"):
            e["PGPASSWORD"] = self.d["PASSWD"].strip('"`\'')
        return e

    def pg_args(self):
        host = self.d.get("HOST", "127.0.0.1:5432")
        h, _, p = host.rpartition(":") if ":" in host else (host, "", "5432")
        a = ["-h", h or "127.0.0.1", "-p", p or "5432", "-U", self.d.get("USER", "forgejo"), "-d", self.d.get("NAME", "forgejo")]
        return a

    def query(self, sql):
        """Rows of a read-only statement, as lists of strings."""
        if self.kind == "sqlite":
            c = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True)
            try:
                return [[str(x) for x in r] for r in c.execute(sql)]
            finally:
                c.close()
        r = subprocess.run(["psql", "-X", "-A", "-t", "-F", "\t", *self.pg_args(), "-c", sql], capture_output=True, text=True, env=self.env())
        if r.returncode:
            die("psql: " + r.stderr.strip())
        return [ln.split("\t") for ln in r.stdout.splitlines() if ln != ""]

    def execute_all(self, statements):
        """All statements in ONE transaction: all or nothing."""
        if self.kind == "sqlite":
            c = sqlite3.connect(self.path, isolation_level=None)
            try:
                c.execute("BEGIN IMMEDIATE")
                try:
                    for s in statements:
                        c.execute(s)
                    c.execute("COMMIT")
                except Exception:
                    c.execute("ROLLBACK")
                    raise
            finally:
                c.close()
            return
        sql = "BEGIN;\n" + ";\n".join(statements) + ";\nCOMMIT;\n"
        r = subprocess.run(["psql", "-X", "-v", "ON_ERROR_STOP=1", *self.pg_args()], input=sql, capture_output=True, text=True, env=self.env())
        if r.returncode:
            die("psql (rolled back): " + r.stderr.strip())

    def other_run_tables(self):
        """Tables outside the known six that carry a run_id, job_id or task_id column: a newer Forgejo may keep run data there too."""
        cols = ("run_id", "job_id", "task_id")
        if self.kind == "sqlite":
            c = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True)
            try:
                out = []
                for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type = 'table'"):
                    for r in c.execute(f'PRAGMA table_info("{t}")'):
                        if r[1] in cols and t not in TABLES:
                            out.append(f"{t}.{r[1]}")
                return out
            finally:
                c.close()
        rows = self.query("SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = current_schema() AND column_name IN "
                          "('run_id','job_id','task_id')")
        return [f"{t}.{c}" for t, c in rows if t not in TABLES]

    def has_table(self, t):
        if self.kind == "sqlite":
            return bool(self.query(f"SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '{t}'"))
        return bool(self.query(f"SELECT 1 FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = '{t}'"))

    def backup(self, outdir):
        os.makedirs(outdir, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        if self.kind == "sqlite":
            dst = os.path.join(outdir, f"forgejo-before-purge-{stamp}.sqlite")
            src, bak = sqlite3.connect(self.path), sqlite3.connect(dst)
            src.backup(bak)
            src.close()
            bak.close()
        else:
            dst = os.path.join(outdir, f"forgejo-before-purge-{stamp}.dump")
            r = subprocess.run(["pg_dump", "-Fc", "-f", dst, *self.pg_args()], capture_output=True, text=True, env=self.env())
            if r.returncode:
                die("pg_dump: " + r.stderr.strip())
        return dst


def under(base, path):
    p = os.path.realpath(path)
    return p == base or p.startswith(base + os.sep)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--app-ini", default="/etc/forgejo/app.ini")
    ap.add_argument("--repo", default="Firewallers/dmzd", help="owner/name")
    ap.add_argument("--before", type=int, required=True, help="delete runs with a run number below this")
    ap.add_argument("--archive", help="copy the log and artifact files of the doomed runs here first")
    ap.add_argument("--backup-dir", help="where the database backup goes (required with --apply)")
    ap.add_argument("--forgejo-stopped", action="store_true", help="say that Forgejo is stopped (required with --apply)")
    ap.add_argument("--ignore-other-tables", action="store_true", help="delete although other tables have run_id/job_id/task_id columns (read the list first)")
    ap.add_argument("--apply", action="store_true", help="really delete; without it only counts are printed")
    a = ap.parse_args()
    if a.apply and not (a.backup_dir and a.forgejo_stopped):
        die("--apply needs --backup-dir and --forgejo-stopped")
    owner, _, name = a.repo.partition("/")
    if not name:
        die("--repo is owner/name")
    db = Db(a.app_ini)
    print(f"database {db.kind}, data directory {db.data}")

    # the schema is the one this script knows
    for t, cols in NEEDED.items():
        have = db.query(f"SELECT 1 FROM {t} LIMIT 1")  # raises/dies when the table is missing
        for c in cols:
            db.query(f'SELECT "{c}" FROM {t} LIMIT 1')

    tables = list(TABLES)
    for t in OPTIONAL:
        if db.has_table(t):
            tables.insert(tables.index("action_task_step"), t)  # before action_task_step and action_task
    other = [o for o in db.other_run_tables() if o.split(".")[0] not in OPTIONAL]
    if other:
        print("other tables with run_id/job_id/task_id columns (this script does NOT clean them):", ", ".join(other))
        if a.apply and not a.ignore_other_tables:
            die("a newer schema than this script knows: read the tables above, then add --ignore-other-tables if they hold nothing that matters")
    rows = db.query(f"""SELECT r.id FROM repository r JOIN "user" u ON u.id = r.owner_id
                        WHERE u.lower_name = '{owner.lower()}' AND r.lower_name = '{name.lower()}'""")
    if len(rows) != 1:
        die(f"repository {a.repo} not found")
    repo = int(rows[0][0])
    busy = db.query(f"SELECT \"index\", status FROM action_run WHERE repo_id = {repo} AND status IN {BUSY}")
    if busy:
        die(f"runs still waiting, running or blocked in {a.repo}: {busy}. Stop or finish them first.")
    runs = db.query(f'SELECT id, "index", status FROM action_run WHERE repo_id = {repo} AND "index" < {a.before} ORDER BY "index"')
    ids = [r[0] for r in runs]
    keep = db.query(f'SELECT count(*) FROM action_run WHERE repo_id = {repo} AND "index" >= {a.before}')[0][0]
    print(f"{a.repo} (repo id {repo}): {len(ids)} runs below {a.before} to delete, {keep} runs kept")
    if not ids:
        return
    inl = ",".join(ids)
    jobs = f"SELECT id FROM action_run_job WHERE run_id IN ({inl})"
    tasks = f"SELECT id FROM action_task WHERE job_id IN ({jobs})"
    where = {"action_task_output": f"task_id IN ({tasks})", "action_task_step": f"task_id IN ({tasks})", "action_task": f"job_id IN ({jobs})",
             "action_artifact": f"run_id IN ({inl})", "action_task_step_summary": f"task_id IN ({tasks})", "action_run_job": f"run_id IN ({inl})", "action_run": f"id IN ({inl})"}
    for t in tables:
        print(f"  {t:20s} {db.query(f'SELECT count(*) FROM {t} WHERE {where[t]}')[0][0]} rows")

    files = []
    for (fn,) in db.query(f"SELECT log_filename FROM action_task WHERE job_id IN ({jobs}) AND log_filename IS NOT NULL AND log_filename <> ''"):
        files.append(os.path.join(db.data, "actions_log", fn))
    for (sp,) in db.query(f"SELECT storage_path FROM action_artifact WHERE run_id IN ({inl}) AND storage_path IS NOT NULL AND storage_path <> ''"):
        files.append(os.path.join(db.data, "actions_artifacts", sp))
    files = [f for f in files if under(db.data, f) and os.path.isfile(f)]
    print(f"  {len(files)} log/artifact files on disk, {sum(os.path.getsize(f) for f in files) // 1024} KiB")
    if not a.apply:
        print("dry run: nothing changed. Add --archive/--backup-dir/--forgejo-stopped/--apply to delete.")
        return

    if a.archive:
        os.makedirs(a.archive, exist_ok=True)
        for f in files:
            dst = os.path.join(a.archive, os.path.relpath(f, db.data))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(f, dst)
        # one list per purge, never over an earlier one: several purges share one archive directory (runs.tsv was overwritten each time until 2026-12-18);
        # tools/forgejo-run-index.py maps every archived run number to its log files from the database backups
        listing = os.path.join(a.archive, time.strftime("runs-%Y%m%d-%H%M%S.tsv"))
        with open(listing, "x", newline="") as fh:
            w = csv.writer(fh, delimiter="\t")
            w.writerow(["run_id", "run_number", "status"])
            w.writerows(runs)
        print(f"archived {len(files)} files and {os.path.basename(listing)} to {a.archive}")
    print("database backup:", db.backup(a.backup_dir))
    db.execute_all([f"DELETE FROM {t} WHERE {where[t]}" for t in tables])
    print("rows deleted in one transaction")
    gone = 0
    for f in files:
        try:
            os.remove(f)
            gone += 1
        except OSError as ex:
            print("could not remove", f, ex)
    print(f"{gone} files removed. Start Forgejo again; run numbers continue from the highest remaining run.")


if __name__ == "__main__":
    main()
