import unittest

import _path  # noqa: F401
from checks import priv_002
from fixtures import TempProject, demo_app, run_check

SQL = """create table public.profiles (id uuid primary key references auth.users(id) on delete cascade, email text);
create table public.notes (id uuid primary key, user_id uuid not null references auth.users(id) on delete cascade, body text);
create table public.devices (id uuid primary key, user_id uuid not null, ip text);
create table public.user_activities (id uuid primary key, owner uuid references public.profiles(id) on delete cascade);
create table public.reset_tokens (id uuid primary key, user_id uuid not null);
create table public.invoices (id uuid primary key, user_id uuid not null);
create table public.prices (id uuid primary key, amount int);
"""
EXPORT = """export async function exportUserData(db, userId) {
  const { data: profile, error } = await db.from("profiles").select("*").eq("id", userId).single();
  const { data: notes, error: second } = await db.from("notes").select("*").eq("user_id", userId);
  if (error || second) throw new Error("read");
%s  return { profile, notes };
}
"""
DELETE = "export async function deleteAccount(admin, userId) {\n%s  await admin.auth.admin.deleteUser(userId);\n}\n"


class DemoTest(unittest.TestCase):
    def test_vulnerable_app(self):
        found = run_check(priv_002, demo_app("vulnerable"))["findings"]
        self.assertEqual([(f["files"][0]["path"], f["files"][0]["line"], f["severity"]) for f in found],
                         [("lib/accountExport.ts", 4, "medium"), ("lib/accountExport.ts", 5, "medium")])
        self.assertIn("leaves out subscriptions, support_notes, terms_acceptances.", found[0]["actually"])
        self.assertIn("(2 places)", found[1]["actually"])

    def test_fixed_app(self):
        self.assertEqual(run_check(priv_002, demo_app("fixed"))["outcome"], "passed")


class Case(unittest.TestCase):
    def said(self, files, sql=SQL):
        with TempProject(dict({"supabase/migrations/001_init.sql": sql}, **files)) as root:
            return [f["actually"] for f in run_check(priv_002, root)["findings"]]


class ExportTest(Case):
    def test_tables_the_export_never_reads(self):
        self.assertEqual(self.said({"lib/export.ts": EXPORT % ""}),
                         ["The data export in lib/export.ts leaves out devices, invoices, user_activities."])
        route = EXPORT.replace("exportUserData(db, userId)", "GET(req)") % ""
        self.assertEqual(self.said({"app/api/account/export/route.ts": route}),
                         ["The data export in app/api/account/export/route.ts leaves out devices, invoices, user_activities."])

    def test_left_alone(self):
        cases = {
            "named in a comment, in the singular or plural":
                {"lib/export.ts": EXPORT % "  // Left out on purpose: devices, invoices and each UserActivity.\n"},
            "read one function away": {
                "lib/export.ts": 'import { more } from "./more";\n' + EXPORT % "  await more(db, userId);\n",
                "lib/more.ts": "export const more = (db, id) => Promise.all(['devices', 'invoices', 'user_activities'].map((t) => db.from(t).select()));\n"},
            "not one person's data": {"lib/export.ts": (EXPORT % "").replace("exportUserData", "exportUsersCsv")},
            "a list, not an account": {"lib/export.ts": 'export async function exportUserData(db, id) {\n'
                                                        '  const { data, error } = await db.from("notes").select("*").eq("user_id", id);\n'
                                                        '  if (error) throw error;\n  return data;\n}\n'},
        }
        for name, files in cases.items():
            with self.subTest(name):
                self.assertEqual(self.said(files), [])


class DeletionTest(Case):
    def test_a_table_with_no_foreign_key(self):
        self.assertEqual(self.said({"lib/account.ts": DELETE % ""}), ["Deleting an account in lib/account.ts leaves rows in devices."])
        with TempProject({"supabase/migrations/001_init.sql": SQL, "lib/account.ts": DELETE % ""}) as root:
            found = run_check(priv_002, root)["findings"][0]
        self.assertEqual(found["headline"], "Deleting an account leaves some of the person's data behind")

    def test_left_alone(self):
        clears = "create function public.delete_everything(who uuid) returns void language sql as $$ delete from public.devices where user_id = who $$;\n"
        loop = ("do $$ declare t text; begin foreach t in array array['devices'] loop execute format("
                "'alter table %I add foreign key (user_id) references users(id) on delete cascade', t); end loop; end $$;\n")
        later = "alter table public.devices add constraint devices_user foreign key (user_id) references auth.users(id) on delete cascade;\n"
        cases = {
            "deleted by the code": ({"lib/account.ts": DELETE % '  await admin.from("devices").delete().eq("user_id", userId);\n'}, SQL),
            "deleted by a SQL function": ({"lib/account.ts": DELETE % ""}, SQL + clears),
            "a foreign key added in a loop": ({"lib/account.ts": DELETE % ""}, SQL + loop),
            "a foreign key added later": ({"lib/account.ts": DELETE % ""}, SQL + later),
            "a button in the browser": ({"components/Delete.tsx": DELETE % ""}, SQL),
            "deletes something else": ({"lib/account.ts": (DELETE % "").replace("admin.auth.admin.deleteUser(userId)", 'admin.from("keys").delete()')}, SQL),
        }
        for name, (files, sql) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.said(files, sql), [])


class HiddenTest(Case):
    PYTHON = ("def export_user_data(db, user_id):\n    out = {}\n%s    try:\n        out['devices'] = db.table('devices').select('*').execute().data\n"
              "    except Exception:\n        out['devices'] = []\n%s    return out\n")

    def test_errors_turned_into_nothing(self):
        said = ["The data export in app/export.py gives an empty section when a read fails."]
        self.assertEqual(self.said({"app/export.py": self.PYTHON % ("", "")}, ""), said)
        caught = ("export async function exportUserData(id) {\n  const notes = await readNotes(id).catch(() => []);\n  return { notes };\n}\n")
        self.assertEqual(self.said({"lib/export.ts": caught}, ""), ["The data export in lib/export.ts gives an empty section when a read fails."])

    def test_left_alone(self):
        thrown = ("export async function exportUserData(id) {\n  try {\n    return await readNotes(id);\n  } catch (error) {\n"
                  "    log([]);\n    throw error;\n  }\n}\n")
        checked = ("export async function exportUserData(db, id) {\n"
                   '  const { data } = checked(await db.from("notes").select("*").eq("user_id", id));\n  return { notes: data ?? [] };\n}\n')
        cases = {
            "the failed section is named": {"app/export.py": self.PYTHON % ("    failed = []\n", "        failed.append('devices')\n    out['failed'] = failed\n")},
            "thrown again": {"lib/export.ts": thrown},
            "checked by a helper": {"lib/export.ts": checked},
            "not an export": {"app/export.py": (self.PYTHON % ("", "")).replace("export_user_data", "load_dashboard")},
        }
        for name, files in cases.items():
            with self.subTest(name):
                self.assertEqual(self.said(files, ""), [])


if __name__ == "__main__":
    unittest.main()
