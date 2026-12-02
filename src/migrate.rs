//! Changelog parser and runner over the Liquibase ledger. `migrations/*.sql` hold the changesets Java's XML
//! changelogs held, with the MD5SUM and DESCRIPTION Liquibase recorded, so a database created here has the
//! ledger Java expects and a database Java created is recognised as up to date.

use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use rusqlite::{Connection, params};

use crate::crypto;

pub const ORG: &str = include_str!("../migrations/org.sql");
pub const NODE: &str = include_str!("../migrations/node.sql");

/// The Liquibase version Java runs; stored in every ledger row.
const LIQUIBASE_VERSION: &str = "5.0.1";
const LOCK_WAIT: Duration = Duration::from_secs(30);

const CREATE_LEDGER: &str = "CREATE TABLE DATABASECHANGELOG (ID VARCHAR(255) NOT NULL, AUTHOR VARCHAR(255) NOT NULL, FILENAME VARCHAR(255) NOT NULL, DATEEXECUTED TEXT NOT NULL, ORDEREXECUTED INTEGER NOT NULL, EXECTYPE VARCHAR(10) NOT NULL, MD5SUM VARCHAR(35), DESCRIPTION VARCHAR(255), COMMENTS VARCHAR(255), TAG VARCHAR(255), LIQUIBASE VARCHAR(20), CONTEXTS VARCHAR(255), LABELS VARCHAR(255), DEPLOYMENT_ID VARCHAR(10))";
const CREATE_LOCK: &str = "CREATE TABLE DATABASECHANGELOGLOCK (ID INTEGER NOT NULL, LOCKED BOOLEAN NOT NULL, LOCKGRANTED TEXT, LOCKEDBY VARCHAR(255), CONSTRAINT PK_DATABASECHANGELOGLOCK PRIMARY KEY (ID))";
const RECORD: &str = "INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID)
    VALUES (?1, ?2, ?3, CURRENT_TIMESTAMP, (SELECT coalesce(max(ORDEREXECUTED), 0) + 1 FROM DATABASECHANGELOG), ?4, ?5, ?6, 'EXECUTED', NULL, NULL, ?7, ?8)";

#[derive(Debug, Clone, PartialEq)]
pub struct Changeset {
    pub author: String,
    pub id: String,
    /// Liquibase's FILENAME: the changeset's `logicalFilePath`.
    pub file: String,
    /// Java's checksum, carried verbatim; `None` for a changeset Java never had.
    pub md5: Option<String>,
    pub description: String,
    pub comments: String,
    pub sql: String,
}

impl Changeset {
    /// What goes into MD5SUM. A changeset without a Java checksum gets a stable one of its own; Liquibase
    /// never sees its id in the XML, so it never compares it.
    pub fn checksum(&self) -> String {
        match &self.md5 {
            Some(md5) => md5.clone(),
            None => format!("9:{}", &crypto::hex(&crypto::sha256(self.sql.trim().as_bytes()))[..32]),
        }
    }

    fn key(&self) -> (String, String, String) {
        (self.id.clone(), self.author.clone(), self.file.clone())
    }
}

/// Parses `--changeset <author>:<id> logicalFilePath:<path>` blocks with optional `--md5`, `--description` and
/// `--comment` lines directly below the header. The author may contain spaces; the id may not.
pub fn parse(changelog: &str) -> Result<Vec<Changeset>> {
    let mut sets: Vec<Changeset> = Vec::new();
    for line in changelog.lines() {
        if let Some(header) = line.strip_prefix("--changeset ") {
            sets.push(parse_header(header)?);
            continue;
        }
        let Some(current) = sets.last_mut() else {
            continue;
        };
        if let Some(md5) = line.strip_prefix("--md5 ") {
            current.md5 = Some(md5.trim().to_string()).filter(|md5| !md5.is_empty());
        } else if let Some(description) = line.strip_prefix("--description ") {
            current.description = description.to_string();
        } else if let Some(comment) = line.strip_prefix("--comment ") {
            current.comments = comment.to_string();
        } else {
            current.sql.push_str(line);
            current.sql.push('\n');
        }
    }
    if sets.is_empty() {
        bail!("changelog holds no '--changeset' block");
    }
    Ok(sets)
}

fn parse_header(header: &str) -> Result<Changeset> {
    let malformed = || anyhow!("changeset header must be '<author>:<id> logicalFilePath:<path>', got '{header}'");
    let (author, rest) = header.split_once(':').ok_or_else(malformed)?;
    let (id, attributes) = rest.split_once(' ').ok_or_else(malformed)?;
    let file = attributes
        .trim()
        .strip_prefix("logicalFilePath:")
        .ok_or_else(malformed)?;
    if author.is_empty() || id.is_empty() || file.is_empty() {
        return Err(malformed());
    }
    Ok(Changeset {
        author: author.into(),
        id: id.into(),
        file: file.into(),
        md5: None,
        description: String::new(),
        comments: String::new(),
        sql: String::new(),
    })
}

/// Applies the changesets missing from `DATABASECHANGELOG`, in file order, one transaction each, and records
/// them in Liquibase's row format. Returns how many ran.
///
/// Fails when a recorded changeset's checksum differs from the changelog's: the schema is then not the one
/// this code was written against.
pub fn migrate(db: &mut Connection, changelog: &str) -> Result<usize> {
    let sets = parse(changelog)?;
    ensure_ledger(db)?;
    let pending = pending(db, &sets)?;
    if pending.is_empty() {
        return Ok(0);
    }
    lock(db)?;
    let outcome = apply(db, &sets);
    db.execute(
        "UPDATE DATABASECHANGELOGLOCK SET LOCKED = 0, LOCKEDBY = NULL, LOCKGRANTED = NULL WHERE ID = 1",
        [],
    )?;
    outcome
}

fn ensure_ledger(db: &Connection) -> Result<()> {
    let has = |table: &str| -> Result<bool> {
        Ok(db.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [table],
            |r| r.get::<_, i64>(0),
        )? == 1)
    };
    if !has("DATABASECHANGELOG")? {
        db.execute_batch(CREATE_LEDGER)?;
    }
    if !has("DATABASECHANGELOGLOCK")? {
        db.execute_batch(CREATE_LOCK)?;
    }
    db.execute("INSERT INTO DATABASECHANGELOGLOCK (ID, LOCKED) SELECT 1, 0 WHERE NOT EXISTS (SELECT 1 FROM DATABASECHANGELOGLOCK WHERE ID = 1)", [])?;
    Ok(())
}

/// The changesets not yet recorded; verifies the checksums of the recorded ones on the way.
fn pending<'a>(db: &Connection, sets: &'a [Changeset]) -> Result<Vec<&'a Changeset>> {
    let mut statement = db.prepare("SELECT ID, AUTHOR, FILENAME, MD5SUM FROM DATABASECHANGELOG")?;
    let rows = statement.query_map([], |r| {
        Ok(((r.get(0)?, r.get(1)?, r.get(2)?), r.get::<_, Option<String>>(3)?))
    })?;
    let recorded: HashMap<(String, String, String), Option<String>> = rows.collect::<rusqlite::Result<_>>()?;
    let mut pending = Vec::new();
    for set in sets {
        match recorded.get(&set.key()) {
            None => pending.push(set),
            Some(Some(md5)) if *md5 != set.checksum() => {
                bail!(
                    "changeset {}::{}::{} was recorded with checksum {md5} but the changelog has {}",
                    set.file,
                    set.id,
                    set.author,
                    set.checksum()
                )
            }
            Some(_) => {}
        }
    }
    Ok(pending)
}

/// Liquibase's own lock row, so a Java node and this one never migrate the same file at once.
fn lock(db: &Connection) -> Result<()> {
    let started = Instant::now();
    let holder = format!("idp-rust (pid {})", std::process::id());
    loop {
        let taken = db.execute("UPDATE DATABASECHANGELOGLOCK SET LOCKED = 1, LOCKEDBY = ?1, LOCKGRANTED = CURRENT_TIMESTAMP WHERE ID = 1 AND LOCKED = 0", [&holder])?;
        if taken == 1 {
            return Ok(());
        }
        if started.elapsed() > LOCK_WAIT {
            let by: Option<String> =
                db.query_row("SELECT LOCKEDBY FROM DATABASECHANGELOGLOCK WHERE ID = 1", [], |r| {
                    r.get(0)
                })?;
            bail!(
                "the changelog lock stayed taken for {} s, held by {}",
                LOCK_WAIT.as_secs(),
                by.unwrap_or_else(|| "nobody on record".into())
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn apply(db: &mut Connection, sets: &[Changeset]) -> Result<usize> {
    // Read again under the lock: another process may have migrated while this one waited.
    let pending: Vec<Changeset> = pending(db, sets)?.into_iter().cloned().collect();
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before 1970")?
        .as_millis();
    let deployment_id = format!("{:010}", millis % 10_000_000_000);
    for set in &pending {
        let tx = db.transaction()?;
        tx.execute_batch(&set.sql)
            .with_context(|| format!("changeset {}::{} failed", set.file, set.id))?;
        tx.execute(
            RECORD,
            params![
                set.id,
                set.author,
                set.file,
                set.checksum(),
                set.description,
                set.comments,
                LIQUIBASE_VERSION,
                deployment_id
            ],
        )?;
        tx.commit()?;
    }
    Ok(pending.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "--liquibase formatted sql

--changeset Ada Lovelace:t-001-first logicalFilePath:changelog-t.xml
--md5 9:00000000000000000000000000000001
--description createTable tableName=a
CREATE TABLE a (id INTEGER NOT NULL);
-- an ordinary comment stays in the body
CREATE TRIGGER a_guard BEFORE DELETE ON a BEGIN SELECT RAISE(ABORT, 'no'); END;

--changeset Ada Lovelace:t-002-second logicalFilePath:changelog-t.xml
--description sql
--comment why it exists
INSERT INTO a VALUES (1);
";

    fn ledger(db: &Connection) -> Vec<(String, i64, String, String)> {
        let mut statement = db
            .prepare("SELECT ID, ORDEREXECUTED, MD5SUM, DESCRIPTION FROM DATABASECHANGELOG ORDER BY ORDEREXECUTED")
            .unwrap();
        statement
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    #[test]
    fn should_parse_changesets_with_their_headers() {
        // given / when
        let sets = parse(SAMPLE).unwrap();
        // then
        assert_eq!(sets.len(), 2);
        assert_eq!(
            (sets[0].author.as_str(), sets[0].id.as_str(), sets[0].file.as_str()),
            ("Ada Lovelace", "t-001-first", "changelog-t.xml")
        );
        assert_eq!(sets[0].md5.as_deref(), Some("9:00000000000000000000000000000001"));
        assert!(sets[0].sql.contains("-- an ordinary comment") && sets[0].sql.contains("END;"));
        assert_eq!(
            (
                sets[1].md5.as_deref(),
                sets[1].comments.as_str(),
                sets[1].description.as_str()
            ),
            (None, "why it exists", "sql")
        );
        assert!(sets[1].checksum().starts_with("9:") && sets[1].checksum().len() == 34);
    }

    #[test]
    fn should_refuse_a_malformed_changelog() {
        // given
        let cases = ["", "--changeset nobody", "--changeset a:b", "--changeset a:b file:x"];
        // when
        let errors = cases.map(|text| parse(text).is_err());
        // then
        assert_eq!(errors, [true; 4]);
    }

    #[test]
    fn should_apply_each_changeset_once_and_record_it_like_liquibase() {
        // given
        let mut db = Connection::open_in_memory().unwrap();
        // when
        let first = migrate(&mut db, SAMPLE).unwrap();
        let second = migrate(&mut db, SAMPLE).unwrap();
        // then
        assert_eq!((first, second), (2, 0));
        let rows = ledger(&db);
        assert_eq!(
            rows[0],
            (
                "t-001-first".into(),
                1,
                "9:00000000000000000000000000000001".into(),
                "createTable tableName=a".into()
            )
        );
        assert_eq!((rows[1].0.as_str(), rows[1].1), ("t-002-second", 2));
        let row: (String, String, String, Option<String>, String, Option<String>, String) = db
            .query_row("SELECT FILENAME, EXECTYPE, COMMENTS, TAG, LIQUIBASE, CONTEXTS, DEPLOYMENT_ID FROM DATABASECHANGELOG WHERE ID = 't-001-first'", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
            })
            .unwrap();
        assert_eq!(
            (
                row.0.as_str(),
                row.1.as_str(),
                row.2.as_str(),
                row.3,
                row.4.as_str(),
                row.5
            ),
            ("changelog-t.xml", "EXECUTED", "", None, "5.0.1", None)
        );
        assert!(row.6.len() == 10 && row.6.bytes().all(|b| b.is_ascii_digit()));
        let lock: (i64, i64, Option<String>) = db
            .query_row("SELECT ID, LOCKED, LOCKEDBY FROM DATABASECHANGELOGLOCK", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!(lock, (1, 0, None));
    }

    #[test]
    fn should_apply_only_what_is_new_when_the_changelog_grows() {
        // given
        let mut db = Connection::open_in_memory().unwrap();
        migrate(&mut db, SAMPLE).unwrap();
        let grown = format!(
            "{SAMPLE}\n--changeset Rust:t-003-third logicalFilePath:changelog-t.sql\n--description sql\nINSERT INTO a VALUES (2);\n"
        );
        // when
        let ran = migrate(&mut db, &grown).unwrap();
        // then
        assert_eq!(ran, 1);
        assert_eq!(
            db.query_row("SELECT count(*) FROM a", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert_eq!(ledger(&db)[2].1, 3);
    }

    #[test]
    fn should_roll_back_a_failing_changeset_and_release_the_lock() {
        // given
        let mut db = Connection::open_in_memory().unwrap();
        let broken = format!(
            "{SAMPLE}\n--changeset Rust:t-003-broken logicalFilePath:x\nINSERT INTO a VALUES (2);\nINSERT INTO missing VALUES (1);\n"
        );
        // when
        let error = migrate(&mut db, &broken).unwrap_err();
        // then
        assert!(
            format!("{error:#}").contains("changeset x::t-003-broken failed"),
            "{error:#}"
        );
        assert_eq!(
            db.query_row("SELECT count(*) FROM a", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert_eq!(ledger(&db).len(), 2);
        assert_eq!(
            db.query_row("SELECT LOCKED FROM DATABASECHANGELOGLOCK", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn should_refuse_a_database_whose_recorded_checksum_differs() {
        // given
        let mut db = Connection::open_in_memory().unwrap();
        migrate(&mut db, SAMPLE).unwrap();
        let edited = SAMPLE.replace(
            "9:00000000000000000000000000000001",
            "9:00000000000000000000000000000002",
        );
        // when
        let error = migrate(&mut db, &edited).unwrap_err().to_string();
        // then
        assert!(
            error.contains("t-001-first") && error.contains("was recorded with checksum"),
            "{error}"
        );
    }

    #[test]
    fn should_parse_both_shipped_changelogs() {
        // given / when
        let (org, node) = (parse(ORG).unwrap(), parse(NODE).unwrap());
        // then
        assert_eq!((org.len(), node.len()), (31, 17));
        assert!(
            org[..30]
                .iter()
                .chain(&node[..7])
                .all(|set| set.md5.is_some() && !set.description.is_empty() && !set.sql.trim().is_empty())
        );
        assert!(node[7..].iter().all(|set| set.md5.is_none() && set.author == "Daniel Siara"));
        assert!(
            org[30..]
                .iter()
                .all(|set| set.md5.is_none() && !set.sql.trim().is_empty())
        );
        assert!(
            org.iter().all(|set| set.file == "changelog-org.xml")
                && node.iter().all(|set| set.file == "changelog-node.xml")
        );
    }

    #[test]
    fn should_upgrade_the_node_billing_schema_without_changing_license_data() {
        let mut db = Connection::open_in_memory().unwrap();
        let old = NODE.split("--changeset Daniel Siara:node-010-organization-billing").next().unwrap();
        assert_eq!(migrate(&mut db, old).unwrap(), 9);
        db.execute(
            "INSERT INTO organization_license (slug, first_started_at, latest_seen_at, license)
             VALUES ('acme', '2027-04-02T12:00:00Z', '2027-04-03T12:00:00Z', 'original-license')",
            [],
        ).unwrap();
        assert_eq!(migrate(&mut db, NODE).unwrap(), 8);
        assert_eq!(migrate(&mut db, NODE).unwrap(), 0);
        let row = db.query_row(
            "SELECT first_started_at, latest_seen_at, license, trial_notice_closed_at, license_valid_from,
             license_valid_until, license_term_subject, pending_license FROM organization_license WHERE slug = 'acme'",
            [],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?, r.get::<_, Option<String>>(4)?, r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?, r.get::<_, Option<String>>(7)?)),
        ).unwrap();
        assert_eq!(row, ("2027-04-02T12:00:00Z".into(), "2027-04-03T12:00:00Z".into(),
            "original-license".into(), None, None, None, None, None));
        for table in ["organization_billing", "organization_billing_period"] {
            let exists: i64 = db.query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table], |r| r.get(0),
            ).unwrap();
            assert_eq!(exists, 1);
        }
    }

    /// The fixture formats are those of tools/dump-java-schema.py.
    fn schema_text(db: &Connection) -> String {
        let mut statement = db
            .prepare("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name")
            .unwrap();
        let blocks: Vec<String> = statement
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                ))
            })
            .unwrap()
            .map(|row| {
                let (kind, name, table, sql) = row.unwrap();
                let body = sql.map_or("-- sql is NULL".to_string(), |sql| format!("{sql}\n;"));
                format!("-- {kind} {name} on {table}\n{body}\n")
            })
            .collect();
        blocks.join("\n")
    }

    fn ledger_text(db: &Connection) -> String {
        let cell = |value: Option<String>| value.unwrap_or_else(|| "\\N".into());
        let mut statement = db
            .prepare("SELECT ID, AUTHOR, FILENAME, CAST(ORDEREXECUTED AS TEXT), EXECTYPE, MD5SUM, DESCRIPTION, COMMENTS, TAG, LIQUIBASE, CONTEXTS, LABELS FROM DATABASECHANGELOG ORDER BY ORDEREXECUTED")
            .unwrap();
        let rows: Vec<String> = statement
            .query_map([], |r| {
                (0..12)
                    .map(|i| r.get::<_, Option<String>>(i).map(cell))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
            .map(|row| row.unwrap().join("\t"))
            .collect();
        rows.join("\n")
    }

    /// The Java ledger without its last column (DEPLOYMENT_ID changes per run) and without the lock table.
    fn java_ledger(tsv: &str) -> String {
        let rows: Vec<String> = tsv
            .lines()
            .skip(1)
            .take_while(|line| !line.is_empty())
            .map(|line| line.rsplit_once('\t').unwrap().0.to_string())
            .collect();
        rows.join("\n")
    }

    fn fixture(name: &str) -> Option<String> {
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/java")
            .join(name);
        match std::fs::read_to_string(&file) {
            Ok(text) => Some(text),
            Err(_) => {
                eprintln!(
                    "SKIPPED: Java fixture {} is missing; run tools/make-java-fixture.sh",
                    file.display()
                );
                None
            }
        }
    }

    /// Liquibase keeps a table's foreign keys in a HashSet, so their order in CREATE TABLE changes from run to
    /// run of Java itself; every other part of the text is compared as is.
    fn foreign_keys_sorted(line: &str) -> String {
        let mut clauses = line.split(", CONSTRAINT ");
        let head = clauses.next().unwrap_or_default();
        let (mut keys, mut rest) = (Vec::new(), Vec::new());
        for clause in clauses {
            // A foreign key ends at the next clause (", UNIQUE ...") or at the table's closing parenthesis.
            let end = clause
                .find(" REFERENCES ")
                .and_then(|at| clause[at..].find(')').map(|close| at + close + 1));
            match end.filter(|_| clause.contains(" FOREIGN KEY ")) {
                Some(end) => {
                    let tail = clause[end..].find([',', ')']).map_or(clause.len(), |next| end + next);
                    keys.push(&clause[..tail]);
                    rest.push(clause[tail..].to_string());
                }
                None => rest.push(format!(", CONSTRAINT {clause}")),
            }
        }
        keys.sort();
        format!(
            "{head}{}{}",
            keys.iter().map(|key| format!(", CONSTRAINT {key}")).collect::<String>(),
            rest.concat()
        )
    }

    /// The changelog up to its first changeset without Java's `--md5`: Java's changesets all come first.
    fn java_part(changelog: &str) -> &str {
        let is_rust_only = |at: &usize| {
            let after_header = changelog[*at..].split_once('\n').map_or("", |(_, rest)| rest);
            !after_header.starts_with("--md5 ")
        };
        changelog
            .match_indices("--changeset ")
            .map(|(at, _)| at)
            .find(is_rust_only)
            .map_or(changelog, |rust_only| &changelog[..rust_only])
    }

    fn assert_same_as_java(changelog: &str, kind: &str) {
        let (Some(schema), Some(tsv)) = (
            fixture(&format!("{kind}-schema.sql")),
            fixture(&format!("{kind}-changelog.tsv")),
        ) else {
            return;
        };
        let mut db = Connection::open_in_memory().unwrap();
        migrate(&mut db, java_part(changelog)).unwrap();
        let ours = schema_text(&db);
        for (line, (mine, java)) in ours.lines().zip(schema.lines()).enumerate() {
            assert_eq!(
                foreign_keys_sorted(mine),
                foreign_keys_sorted(java),
                "{kind} schema differs from Java's at line {}",
                line + 1
            );
        }
        assert_eq!(
            ours.lines().count(),
            schema.lines().count(),
            "{kind} schema differs from Java's in length"
        );
        assert_eq!(ledger_text(&db), java_ledger(&tsv), "{kind} ledger differs from Java's");
    }

    #[test]
    fn should_create_the_org_schema_and_ledger_liquibase_creates() {
        // given / when / then
        assert_same_as_java(ORG, "org");
    }

    #[test]
    fn should_create_the_node_schema_and_ledger_liquibase_creates() {
        // given / when / then
        assert_same_as_java(NODE, "node");
    }

    #[test]
    fn should_run_only_the_rust_changesets_on_a_java_created_database() {
        // given: a copy of the org database Java wrote
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/java/data/orgs/acme.db");
        if !source.exists() {
            eprintln!("SKIPPED: Java fixture {} is missing", source.display());
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("acme.db");
        std::fs::copy(&source, &copy).unwrap();
        let mut db = Connection::open(&copy).unwrap();
        // when
        let ran = migrate(&mut db, ORG).unwrap();
        // then
        let rust_only = parse(ORG).unwrap().iter().filter(|set| set.md5.is_none()).count();
        assert_eq!(ran, rust_only);
    }
}
