"""Read the app's DNS settings for the email and domain checks, through one DNS-over-HTTPS resolver.

The names come from the project (lib.dnsnames): its sender addresses, its site addresses and the hosts under them,
each apex with www, and each --name. Nothing is guessed. The questions (lib.doh.gather) go to one resolver, with
GET, one at a time and at most 120: Cloudflare (cloudflare-dns.com, the default) or Google (dns.google). That host
learns which names were asked about, so name it to the user before running this.

Each answer is printed on its own line, as the resolver sent it. Pipe them into snapshot.py, which keeps the name,
type, status and records of each:

    dnslookup.py --root . | snapshot.py --out .stillopen/snapshots dns answers

--dry-run prints the names and where each was found, and sends nothing.

Usage: dnslookup.py --root PROJECT [--name HOST ...] [--resolver cloudflare|google] [--snapshots DIR] [--dry-run]
Exit codes: 0 every question answered, 1 some were not (what was answered is still printed), 2 nothing to ask.
"""
import argparse
import json
import sys

from lib import context, dnsnames, doh

MAX_FAILURES = 3


def plan_lines(names, resolver_host):
    lines = ["DNS questions for %d hostname%s and %d mail domain%s, to %s (at most %d questions):" % (
        len(names.hosts), "" if len(names.hosts) == 1 else "s", len(names.mail), "" if len(names.mail) == 1 else "s",
        resolver_host, doh.MAX_QUERIES)]
    for name in sorted(set(names.hosts) | set(names.mail), key=lambda item: (doh.registrable(item), item)):
        roles = [role for role, members in (("host", names.hosts), ("mail", names.mail)) if name in members]
        lines.append("  %-40s %-10s from %s" % (name, " and ".join(roles), names.origins.get(name, "the code")))
    return lines


def lookup(names, resolver, out, err, limit=doh.MAX_QUERIES):
    """Ask the resolver, print each answer to `out`; (rows, why it stopped or None, failed questions)."""
    failed = []

    def ask(name, kind):
        try:
            data, row = resolver.fetch(name, kind)
        except doh.Failed as exc:
            failed.append("%s %s: %s" % (name, kind, exc))
            err.write("No answer for %s %s: %s\n" % (name, kind, exc))
            if len(failed) >= MAX_FAILURES:
                raise doh.Stop("%d questions got no answer" % len(failed))
            return None
        out.write(json.dumps(data, separators=(",", ":"), sort_keys=True, ensure_ascii=True) + "\n")
        out.flush()
        return row

    rows, stopped = doh.gather(names.hosts, names.mail, ask, limit=limit)
    return rows, stopped, failed


def main(argv=None, stdout=None, stderr=None, resolver=None):
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    parser = argparse.ArgumentParser(description="Ask one DNS-over-HTTPS resolver what the email and domain checks "
                                                 "need, and print its answers, one a line, for snapshot.py.")
    parser.add_argument("--root", required=True, help="the project, whose code and settings give the names")
    parser.add_argument("--name", action="append", default=[], help="another hostname of the app (repeatable)")
    parser.add_argument("--resolver", choices=sorted(doh.RESOLVERS), default="cloudflare",
                        help="the resolver to ask (default cloudflare: cloudflare-dns.com; google: dns.google)")
    parser.add_argument("--snapshots", help="the snapshots folder, for the Supabase site URL and redirect allow list")
    parser.add_argument("--dry-run", action="store_true", help="print the names and send nothing")
    args = parser.parse_args(argv)
    bad = [name for name in args.name if not dnsnames.usable(name)]
    if bad:
        stderr.write("Not a public hostname: %s\n" % ", ".join(bad))
        return 2
    try:
        names = dnsnames.collect(context.Context(args.root, snapshots_dir=args.snapshots), extra=args.name,
                                 mail_extra=args.name)
    except (OSError, ValueError) as exc:
        stderr.write("Could not read the project: %s\n" % exc)
        return 2
    if not names.hosts and not names.mail:
        stderr.write("No hostname or sender address of the app's own was found: give one with --name.\n")
        return 2
    resolver = resolver or doh.Resolver(doh.RESOLVERS[args.resolver])
    lines = plan_lines(names, resolver.host)
    if args.dry_run:
        stdout.write("\n".join(lines) + "\nNothing was sent.\n")
        return 0
    stderr.write("\n".join(lines) + "\n")
    rows, stopped, failed = lookup(names, resolver, stdout, stderr)
    said = "Asked %s %d question%s and printed %d answer%s." % (
        resolver.host, len(rows) + len(failed), "" if len(rows) + len(failed) == 1 else "s", len(rows),
        "" if len(rows) == 1 else "s")
    if stopped:
        said += " Stopped early: %s. The checks will say what they could not read." % stopped
    stderr.write(said + "\n")
    return 1 if stopped or failed else 0


if __name__ == "__main__":
    sys.exit(main())
