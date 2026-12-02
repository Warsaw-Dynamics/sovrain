//! Unit tests of backup.rs: the Java tests of BundleCodec, BundleUpgrades, BundleValidator, AgeEnvelope,
//! BundleTablesCoverage and OrgImporter's golden bundle, on the version 1 bundle Java committed
//! (tests/fixtures/backup/bundle-v1.json, the export of Java's BackupSeed organization).

use super::age::{self, KeyPair, Recipient};
use super::*;

const T: &str = "2026-10-01T09:00:00Z";

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/backup")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The seeded organization as a current-version file.
fn seeded() -> String {
    String::from_utf8(Bundle::read(&fixture("bundle-v1.json")).unwrap().write()).unwrap()
}

fn tree_of(json: &str) -> Json {
    serde_json::from_str(json).unwrap()
}

fn file_of(tree: &Json) -> Vec<u8> {
    let mut out = String::new();
    tree.print(0, &mut out);
    out.into_bytes()
}

fn row<'a>(tree: &'a mut Json, section: &str, index: usize) -> &'a mut Json {
    let Json::Object(members) = tree else {
        panic!("not an object")
    };
    let (_, rows) = members.iter_mut().find(|(key, _)| key == section).unwrap();
    let Json::List(rows) = rows else {
        panic!("{section} is not a list")
    };
    &mut rows[index]
}

fn remove(tree: &mut Json, keys: &[&str]) {
    let Json::Object(members) = tree else {
        panic!("not an object")
    };
    members.retain(|(key, _)| !keys.contains(&key.as_str()));
}

fn object(members: &[(&str, Json)]) -> Json {
    Json::Object(
        members
            .iter()
            .map(|(key, value)| (key.to_string(), value.clone()))
            .collect(),
    )
}

fn text(value: &str) -> Json {
    Json::Text(value.to_string())
}

/// The problems of the seeded bundle after a change to its tree.
fn problems_after(change: impl FnOnce(&mut Json)) -> Vec<String> {
    let mut tree = tree_of(&seeded());
    change(&mut tree);
    problems(&Bundle::read(&file_of(&tree)).unwrap(), |_| None)
}

fn rejection(file: &[u8]) -> String {
    Bundle::read(file).err().expect("the file is refused").to_string()
}

// ---- codec -----------------------------------------------------------------------------------------------------

#[test]
fn should_read_back_what_it_wrote() {
    // given
    let written = seeded();
    // when
    let again = Bundle::read(written.as_bytes()).unwrap().write();
    // then
    assert_eq!(String::from_utf8(again).unwrap(), written);
}

#[test]
fn should_write_the_layout_java_writes_with_nulls_instead_of_omissions() {
    // when
    let json = seeded();
    // then
    assert!(
        json.starts_with("{\n  \"format\" : \"idp-org-export\",\n  \"version\" : 12,\n  \"exportedBy\" : \"idp dev\",")
    );
    assert!(json.contains("\"invitedAt\" : null"));
    assert!(json.contains("\"users\" : [ {\n    \"externalId\" : \"u-ada\",\n    \"login\" : \"ada\","));
    assert!(json.contains("\"orgBranding\" : [ ],"));
    assert!(json.contains("  \"vault\" : {\n    \"meks\" : [ ],"));
    assert!(json.ends_with("\"twoStepPolicy\" : [ ],\n  \"userPhotos\" : [ ],\n  \"avatarSettings\" : [ ]\n}"));
}

#[test]
fn should_reject_an_unknown_field() {
    // given
    let json = seeded().replace("\"login\" : \"ada\"", "\"login\" : \"ada\", \"nickname\" : \"a\"");
    // when
    let message = rejection(json.as_bytes());
    // then
    assert_eq!(
        message,
        "The backup does not match bundle version 12: Unrecognized field \"nickname\" in users[0]"
    );
}

#[test]
fn should_reject_a_missing_field() {
    // given
    let json = seeded().replace("\"login\" : \"ada\",", "");
    // when
    let message = rejection(json.as_bytes());
    // then
    assert_eq!(
        message,
        "The backup does not match bundle version 12: Missing property 'login' in users[0]"
    );
}

#[test]
fn should_reject_a_repeated_key_trailing_content_and_values_of_another_type() {
    // given
    let json = seeded();
    let repeated = json.replace("\"login\" : \"ada\"", "\"login\" : \"eve\", \"login\" : \"ada\"");
    let trailing = format!("{json} {{}}");
    let null_flag = json.replace("\"system\" : true", "\"system\" : null");
    let number_as_text = json.replace("\"acsIndex\" : 0", "\"acsIndex\" : \"0\"");
    let text_as_number = json.replace("\"login\" : \"ada\"", "\"login\" : 7");
    let wide_int = json.replace("\"acsIndex\" : 0", "\"acsIndex\" : 4294967296");
    let bad_base64 = json.replace("\"secretHash\" : \"", "\"secretHash\" : \"*");
    let list_as_null = json.replace("\"userAttributes\" : [ {", "\"userAttributes\" : null, \"x\" : [ {");
    // when / then
    assert!(
        rejection(repeated.as_bytes())
            .starts_with("The file is not a JSON organization export: Duplicate field 'login'")
    );
    assert!(
        rejection(trailing.as_bytes()).starts_with("The file is not a JSON organization export: trailing characters")
    );
    assert!(rejection(null_flag.as_bytes()).ends_with("groups[0].system must be true or false"));
    assert!(
        rejection(number_as_text.as_bytes()).ends_with("samlAcsEndpoints[0].acsIndex must be a 32-bit whole number")
    );
    assert!(rejection(text_as_number.as_bytes()).ends_with("users[0].login must be text or null"));
    assert!(rejection(wide_int.as_bytes()).ends_with("samlAcsEndpoints[0].acsIndex must be a 32-bit whole number"));
    assert!(rejection(bad_base64.as_bytes()).contains("oidcClients[0].secretHash is not base64"));
    assert!(rejection(list_as_null.as_bytes()).ends_with("userAttributes must be a list"));
}

#[test]
fn should_reject_another_format() {
    // given
    let json = seeded().replace("idp-org-export", "keycloak-realm");
    // when / then
    assert_eq!(
        rejection(json.as_bytes()),
        "Not a Sovrain organization export (format 'keycloak-realm')."
    );
}

#[test]
fn should_reject_a_file_that_is_not_a_json_object() {
    // given
    let png = [0x89, b'P', b'N', b'G', b'\r', b'\n'];
    // when / then
    assert!(rejection(&png).starts_with("The file is not a JSON organization export:"));
    assert_eq!(
        rejection(b"[1]"),
        "The file is not a JSON organization export: expected a JSON object."
    );
    assert!(rejection(b"").starts_with("The file is not a JSON organization export:"));
}

#[test]
fn should_read_a_file_that_starts_with_a_byte_order_mark() {
    // given
    let file = [b"\xEF\xBB\xBF".as_slice(), seeded().as_bytes()].concat();
    // when / then
    assert_eq!(Bundle::read(&file).unwrap().count("users"), 3);
}

#[test]
fn should_read_a_version_4_bundle_with_account_recovery_and_delegation_defaults() {
    // given
    let mut tree = tree_of(&seeded());
    tree.put("version", Json::Int(4));
    remove(
        &mut tree,
        &["orgAccountRecovery", "delegationPolicy", "delegationProtectedGroups"],
    );
    // when
    let read = Bundle::read(&file_of(&tree)).unwrap();
    // then
    assert_eq!(read.count("orgAccountRecovery"), 0);
    assert_eq!(read.count("delegationPolicy"), 0);
    assert_eq!(
        read.section("delegationProtectedGroups").column("group"),
        [Some("Admins"), Some("Owners")]
    );
    assert_eq!(
        read.section("delegationProtectedGroups").column("insertedAt"),
        [Some("2026-10-02T09:14:00Z"); 2]
    );
}

#[test]
fn should_read_a_version_5_bundle_with_delegation_defaults_and_keep_its_account_recovery() {
    // given a version 5 file: account recovery, no delegation yet
    let mut tree = tree_of(&seeded());
    tree.put("version", Json::Int(5));
    remove(&mut tree, &["delegationPolicy", "delegationProtectedGroups"]);
    let recovery = object(&[
        ("passwordReset", Json::Bool(false)),
        ("resetRequiresSecondFactor", Json::Bool(true)),
        ("resetLinkMinutes", Json::Int(15)),
        ("emailTwoStepReset", Json::Bool(true)),
        ("notifyAdmins", Json::Bool(true)),
        ("endOtherSessions", Json::Bool(false)),
        ("notifyUser", Json::Bool(true)),
        ("updatedAt", text(T)),
    ]);
    tree.put("orgAccountRecovery", Json::List(vec![recovery]));
    // when
    let read = Bundle::read(&file_of(&tree)).unwrap();
    // then
    let recovery = read.section("orgAccountRecovery").rows().next().unwrap();
    assert!(!recovery.flag("passwordReset"));
    assert_eq!(recovery.int("resetLinkMinutes"), 15);
    assert_eq!(read.count("delegationPolicy"), 0);
    assert_eq!(read.count("delegationProtectedGroups"), 2);
}

#[test]
fn should_read_a_version_8_bundle_as_optional_two_step_with_no_group_requiring_it() {
    // given a version 8 file: no two-step policy, groups without the flag
    let mut tree = tree_of(&seeded().replace(
        ",\n    \"requireTwoStep\" : false\n  }, {\n    \"name\"",
        "\n  }, {\n    \"name\"",
    ));
    tree.put("version", Json::Int(8));
    remove(&mut tree, &["twoStepPolicy"]);
    let Json::Object(last_group) = row(&mut tree, "groups", 3) else {
        panic!()
    };
    last_group.retain(|(key, _)| key != "requireTwoStep");
    // when
    let read = Bundle::read(&file_of(&tree)).unwrap();
    // then
    assert_eq!(read.count("twoStepPolicy"), 0);
    assert!(read.section("groups").rows().all(|group| !group.flag("requireTwoStep")));
}

#[test]
fn should_read_a_version_9_bundle_with_no_application_requiring_two_step() {
    // given a version 9 file: applications without the flag
    let mut tree = tree_of(&seeded());
    tree.put("version", Json::Int(9));
    for index in 0..2 {
        let Json::Object(app) = row(&mut tree, "applications", index) else {
            panic!()
        };
        app.retain(|(key, _)| key != "requireTwoStep");
    }
    // when
    let read = Bundle::read(&file_of(&tree)).unwrap();
    // then
    assert!(
        read.section("applications")
            .rows()
            .all(|app| !app.flag("requireTwoStep"))
    );
}

#[test]
fn should_still_read_and_validate_the_committed_version_1_bundle() {
    // when
    let bundle = Bundle::read(&fixture("bundle-v1.json")).unwrap();
    // then: every later field got its default
    assert_eq!(problems(&bundle, |_| None), Vec::<String>::new());
    assert_eq!(bundle.section("customDomains").column("primarySince"), [None]);
    assert!(
        bundle
            .section("groups")
            .column("externalId")
            .iter()
            .all(|id| id.is_some_and(|id| id.len() == 22))
    );
    assert_eq!(
        bundle.section("samlConfigs").column("mfaContextClass"),
        [Some("REFEDS_MFA")]
    );
    assert!(
        bundle
            .section("applications")
            .rows()
            .all(|app| !app.flag("allowDelegation"))
    );
    assert_eq!(
        bundle.count("meks") + bundle.count("blobFiles") + bundle.count("twoStepPolicy"),
        0
    );
}

// ---- upgrades --------------------------------------------------------------------------------------------------

fn tree(version: i64) -> Json {
    object(&[("format", text(FORMAT)), ("version", Json::Int(version))])
}

fn upgraded(from: i64, mut tree: Json) -> Json {
    UPGRADERS[from as usize - 1](&mut tree).unwrap();
    tree
}

#[test]
fn should_have_one_upgrader_per_released_version() {
    assert_eq!(CURRENT_VERSION, 12);
    assert_eq!(UPGRADERS.len(), 11);
}

#[test]
fn should_give_older_bundles_no_branding_recovery_policy_or_two_step_policy() {
    // when
    let (v4, v5, v9) = (upgraded(3, tree(3)), upgraded(4, tree(4)), upgraded(8, tree(8)));
    // then
    assert_eq!(v4.get("orgBranding"), Some(&Json::List(vec![])));
    assert_eq!(v5.get("orgAccountRecovery"), Some(&Json::List(vec![])));
    assert_eq!(v9.get("twoStepPolicy"), Some(&Json::List(vec![])));
}

#[test]
fn should_give_older_bundles_no_photos_and_the_default_avatar_style() {
    // when
    let v11 = upgraded(10, tree(10));
    // then
    assert_eq!(v11.get("userPhotos"), Some(&Json::List(vec![])));
    assert_eq!(v11.get("avatarSettings"), Some(&Json::List(vec![])));
}

#[test]
fn should_report_photos_and_avatar_styles_an_upload_could_not_have_made() {
    // given
    let photo = |user: &str, id: &str, jpeg: &[u8]| {
        object(&[
            ("user", text(user)),
            ("id", text(id)),
            ("jpeg", text(&STANDARD.encode(jpeg))),
            ("createdAt", text("2026-10-02T09:14:00Z")),
        ])
    };
    let setting = |style: &str| object(&[("style", text(style)), ("updatedAt", text("2026-10-02T09:14:00Z"))]);
    // when
    let found = problems_after(|tree| {
        tree.put(
            "userPhotos",
            Json::List(vec![
                photo("u-ada", "bad", b"GIF89a"),
                photo("u-ghost", "AAAAAAAAAAAAAAAAAAAAAA", b"\xff\xd8\xff\xe0"),
            ]),
        );
        tree.put("avatarSettings", Json::List(vec![setting("neon"), setting("paper")]));
    });
    // then
    assert_eq!(
        found,
        [
            "user photo refers to user 'u-ghost', which is not in this backup",
            "photo of u-ada has an invalid id 'bad'",
            "photo of u-ada: the photo is not a JPEG",
            "the backup has 2 avatar settings rows; an organization has at most one",
            "unknown avatar style 'neon'",
        ]
    );
}

#[test]
fn should_refuse_a_bundle_from_a_newer_idp_and_one_without_a_version() {
    // given
    let newer = file_of(&tree(13));
    let none = file_of(&object(&[("format", text(FORMAT))]));
    let zero = file_of(&tree(0));
    let texted = file_of(&object(&[("format", text(FORMAT)), ("version", text("3"))]));
    // when / then
    assert_eq!(
        rejection(&newer),
        "This backup was made by a newer Sovrain (bundle version 13); this node imports versions 1–12."
    );
    assert_eq!(rejection(&none), "The backup has no valid version: ''.");
    assert_eq!(rejection(&zero), "The backup has no valid version: '0'.");
    assert_eq!(rejection(&texted), "The backup has no valid version: '\"3\"'.");
    assert_eq!(
        importable_version::RULES,
        ["has_a_valid_version", "is_not_from_a_newer_idp"]
    );
    assert_eq!(is_an_export::RULES, ["is_an_object", "names_our_format"]);
}

#[test]
fn should_give_version_1_custom_domains_no_primary_since() {
    // given
    let mut v1 = tree(1);
    let domain = object(&[
        ("host", text("login.acme.test")),
        ("createdAt", text("2026-01-01T00:00:00Z")),
    ]);
    v1.put("customDomains", Json::List(vec![domain]));
    // when
    let (with, without) = (upgraded(1, v1), upgraded(1, tree(1)));
    // then
    assert_eq!(with.rows("customDomains")[0].get("primarySince"), Some(&Json::Null));
    assert_eq!(without.get("customDomains"), Some(&Json::List(vec![])));
}

#[test]
fn should_give_groups_an_external_id_when_upgrading_from_version_2() {
    // given
    let mut v2 = tree(2);
    let groups = ["Engineers", "Sales"].map(|name| object(&[("name", text(name))]));
    v2.put("groups", Json::List(groups.to_vec()));
    // when
    let upgraded = upgraded(2, v2);
    // then
    let (first, second) = (
        upgraded.rows("groups")[0].text("externalId"),
        upgraded.rows("groups")[1].text("externalId"),
    );
    assert_eq!(first.len(), 22);
    assert_ne!(first, second);
}

#[test]
fn should_close_every_application_of_a_version_5_bundle_to_delegation_and_protect_owners_and_admins() {
    // given
    let mut v5 = tree(5);
    v5.put("exportedAt", text("2026-10-01T09:00:00Z"));
    v5.put("applications", Json::List(vec![object(&[("slug", text("wiki"))])]));
    let group = |name: &str, kind: Json| object(&[("name", text(name)), ("builtinKind", kind)]);
    let groups = vec![
        group("Everyone", text("ALL")),
        group("Admins", text("ADMINS")),
        group("Owners", text("OWNERS")),
        group("Engineering", Json::Null),
    ];
    v5.put("groups", Json::List(groups));
    // when
    let upgraded = upgraded(5, v5);
    // then
    assert_eq!(
        upgraded.rows("applications")[0].get("allowDelegation"),
        Some(&Json::Bool(false))
    );
    assert_eq!(upgraded.get("delegationPolicy"), Some(&Json::List(vec![])));
    let protected = upgraded.rows("delegationProtectedGroups");
    assert_eq!(protected.len(), 2);
    assert_eq!(
        (protected[0].text("group"), protected[1].text("group")),
        ("Admins", "Owners")
    );
    assert_eq!(protected[0].text("insertedAt"), "2026-10-01T09:00:00Z");
}

#[test]
fn should_give_older_bundles_closed_registration_and_no_registered_clients() {
    // given
    let mut v11 = tree(11);
    v11.put(
        "oidcClients",
        Json::List(vec![object(&[("application", text("wiki"))])]),
    );
    // when
    let upgraded = upgraded(11, v11);
    // then
    let client = &upgraded.rows("oidcClients")[0];
    assert_eq!(client.get("initiateLoginUri"), Some(&Json::Null));
    assert_eq!(client.get("registrationTokenHash"), Some(&Json::Null));
    assert_eq!(upgraded.get("oidcRegistrationPolicy"), Some(&Json::List(vec![])));
}

#[test]
fn should_give_saml_the_refeds_class_the_vault_its_sections_and_no_application_two_step() {
    // given
    let mut v6 = tree(6);
    v6.put(
        "samlConfigs",
        Json::List(vec![object(&[("application", text("wiki"))])]),
    );
    let mut v9 = tree(9);
    v9.put("applications", Json::List(vec![object(&[("slug", text("wiki"))])]));
    let mut broken = tree(9);
    broken.put("applications", Json::List(vec![Json::Int(1)]));
    // when
    let (v7, v8, v10) = (upgraded(6, v6), upgraded(7, tree(7)), upgraded(9, v9));
    // then
    assert_eq!(v7.rows("samlConfigs")[0].text("mfaContextClass"), "REFEDS_MFA");
    let Some(Json::Object(vault)) = v8.get("vault") else {
        panic!("no vault")
    };
    assert_eq!(
        vault.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(),
        VAULT_SECTIONS
    );
    assert_eq!(
        v10.rows("applications")[0].get("requireTwoStep"),
        Some(&Json::Bool(false))
    );
    assert_eq!(
        rejection(&file_of(&broken)),
        "The backup does not match bundle version 9: applications holds a row that is not an object"
    );
}

// ---- validation ------------------------------------------------------------------------------------------------

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n-not-really-an-image";

fn with_branding(tree: &mut Json, change: impl FnOnce(&mut Json)) {
    let mut branding = object(&[
        ("appName", text("Acme")),
        ("titlePrefix", text("Acme")),
        ("darkHeaderBg", text("#111111")),
        ("darkHeaderFg", text("#eeeeee")),
        ("lightHeaderBg", text("#ffffff")),
        ("lightHeaderFg", text("#222222")),
        ("darkIcon", text(&STANDARD.encode(PNG))),
        ("darkIconType", text("image/png")),
        ("lightIcon", Json::Null),
        ("lightIconType", Json::Null),
        ("updatedAt", text(T)),
    ]);
    change(&mut branding);
    tree.put("orgBranding", Json::List(vec![branding]));
}

#[test]
fn should_find_nothing_wrong_with_an_exported_org() {
    assert_eq!(problems_after(|_| ()), Vec::<String>::new());
    assert_eq!(problems_after(|tree| with_branding(tree, |_| ())), Vec::<String>::new());
    // A deleted 'bob' sits beside the live one, and an org that never signed has no OIDC keys.
    assert_eq!(
        problems_after(|tree| tree.put("oidcSigningKeys", Json::List(vec![]))),
        Vec::<String>::new()
    );
}

#[test]
fn should_apply_the_branding_forms_rules() {
    // when
    let colour = problems_after(|tree| with_branding(tree, |b| b.put("darkHeaderBg", text("red; }"))));
    let upper = problems_after(|tree| with_branding(tree, |b| b.put("darkHeaderBg", text("#1E293B"))));
    let blank = problems_after(|tree| with_branding(tree, |b| b.put("appName", text(""))));
    let padded = problems_after(|tree| with_branding(tree, |b| b.put("appName", text(" Acme"))));
    let no_prefix = problems_after(|tree| with_branding(tree, |b| b.put("titlePrefix", Json::Null)));
    let wrong_type = problems_after(|tree| with_branding(tree, |b| b.put("darkIconType", text("image/svg+xml"))));
    let orphan_type = problems_after(|tree| with_branding(tree, |b| b.put("lightIconType", text("image/png"))));
    let two_rows = problems_after(|tree| {
        with_branding(tree, |_| ());
        let twice = vec![tree.rows("orgBranding")[0].clone(); 2];
        tree.put("orgBranding", Json::List(twice));
    });
    // then
    assert_eq!(colour, ["branding: Colour must be lower-case #rrggbb, got 'red; }'."]);
    assert_eq!(upper, ["branding: Colour must be lower-case #rrggbb, got '#1E293B'."]);
    assert_eq!(blank, ["branding: Application name must be 1–40 characters."]);
    assert_eq!(
        padded,
        ["branding: Application name must not start or end with spaces, got ' Acme'."]
    );
    assert_eq!(no_prefix, ["branding: Title prefix is missing."]);
    assert_eq!(
        wrong_type,
        ["branding: icon type 'image/svg+xml' does not match its bytes"]
    );
    assert_eq!(orphan_type, ["branding: icon type 'image/png' without an icon"]);
    assert_eq!(
        two_rows,
        ["the backup has 2 branding rows; an organization has at most one"]
    );
}

fn recovery_row(minutes: i64) -> Json {
    object(&[
        ("passwordReset", Json::Bool(true)),
        ("resetRequiresSecondFactor", Json::Bool(true)),
        ("resetLinkMinutes", Json::Int(minutes)),
        ("emailTwoStepReset", Json::Bool(false)),
        ("notifyAdmins", Json::Bool(true)),
        ("endOtherSessions", Json::Bool(true)),
        ("notifyUser", Json::Bool(true)),
        ("updatedAt", text(T)),
    ])
}

#[test]
fn should_apply_the_admin_pages_rules_to_the_policies() {
    // when
    let odd_expiry = problems_after(|tree| tree.put("orgAccountRecovery", Json::List(vec![recovery_row(45)])));
    let two_recoveries = problems_after(|tree| tree.put("orgAccountRecovery", Json::List(vec![recovery_row(30); 2])));
    let policy = |requirement: &str, days: i64| {
        object(&[
            ("requirement", text(requirement)),
            ("graceDays", Json::Int(days)),
            ("updatedAt", text(T)),
        ])
    };
    let odd_policy = problems_after(|tree| tree.put("twoStepPolicy", Json::List(vec![policy("SOMETIMES", 5)])));
    let two_policies = problems_after(|tree| tree.put("twoStepPolicy", Json::List(vec![policy("ADMINS", 7); 2])));
    let system_group = problems_after(|tree| row(tree, "groups", 0).put("requireTwoStep", Json::Bool(true)));
    let custom_group = problems_after(|tree| row(tree, "groups", 3).put("requireTwoStep", Json::Bool(true)));
    let delegation = object(&[
        ("mode", text("OFF")),
        ("maxDays", Json::Int(14)),
        ("requireMfa", Json::Bool(false)),
        ("notifyOwner", Json::Bool(true)),
        ("actorClaim", Json::Bool(true)),
        ("updatedAt", text(T)),
    ]);
    let two_delegations = problems_after(|tree| tree.put("delegationPolicy", Json::List(vec![delegation; 2])));
    let registration = object(&[("initialAccessTokenHash", text("AAAA")), ("updatedAt", text(T))]);
    let two_registrations =
        problems_after(|tree| tree.put("oidcRegistrationPolicy", Json::List(vec![registration; 2])));
    // then
    assert_eq!(
        odd_expiry,
        ["account recovery: Reset link expiry must be 15, 30 or 60 minutes, got 45."]
    );
    assert_eq!(
        two_recoveries,
        ["the backup has 2 account recovery rows; an organization has at most one"]
    );
    assert_eq!(
        odd_policy,
        [
            "TwoStepPolicy.requirement 'SOMETIMES' is not one of OFF, OPTIONAL, ADMINS, EVERYONE",
            "two-step policy: Time to set up two-step sign-in must be 0, 3, 7, 14 or 30 days, got 5."
        ]
    );
    assert_eq!(
        two_policies,
        ["the backup has 2 two-step policy rows; an organization has at most one"]
    );
    assert_eq!(
        system_group,
        ["group 'All' is a system group and cannot require two-step sign-in"]
    );
    assert_eq!(custom_group, Vec::<String>::new());
    assert_eq!(
        two_delegations,
        ["the backup has 2 delegation policy rows; an organization has at most one"]
    );
    assert_eq!(
        two_registrations,
        ["the backup has 2 client registration policy rows; an organization has at most one"]
    );
}

#[test]
fn should_report_rows_that_refer_to_something_not_in_the_backup() {
    // when
    let ghost = problems_after(|tree| row(tree, "groupMemberships", 0).put("user", text("u-ghost")));
    let no_saml = problems_after(|tree| row(tree, "samlAttributeMappings", 0).put("application", text("portal")));
    let protected = problems_after(|tree| row(tree, "delegationProtectedGroups", 0).put("group", text("Ghosts")));
    // then
    assert_eq!(
        ghost,
        ["group membership of 'All' refers to user 'u-ghost', which is not in this backup"]
    );
    assert_eq!(
        no_saml,
        ["SAML attribute mapping refers to SAML application 'portal', which is not in this backup"]
    );
    assert_eq!(
        protected,
        ["delegation protected group refers to group 'Ghosts', which is not in this backup"]
    );
}

#[test]
fn should_report_duplicates_missing_groups_and_an_org_nobody_can_sign_in_to() {
    // when
    let twice = problems_after(|tree| row(tree, "groups", 3).put("name", text("All")));
    let no_password = problems_after(|tree| row(tree, "users", 0).put("hashedPassword", Json::Null));
    let no_admins = problems_after(|tree| row(tree, "groups", 1).put("builtinKind", Json::Null));
    let two_domains = problems_after(|tree| {
        let other = object(&[
            ("host", text("sso.acme.test")),
            ("createdAt", text(T)),
            ("primarySince", Json::Null),
        ]);
        let domains = vec![tree.rows("customDomains")[0].clone(), other];
        tree.put("customDomains", Json::List(domains));
    });
    // then
    assert!(
        twice.contains(&"group name 'All' appears more than once".to_string()),
        "{twice:?}"
    );
    assert_eq!(
        no_password,
        ["no owner in this backup can sign in: the Owners group needs a member with a password"]
    );
    assert_eq!(no_admins, ["the backup has no built-in ADMINS group"]);
    assert_eq!(
        two_domains,
        ["the backup has 2 custom domains; an organization has at most one"]
    );
}

#[test]
fn should_check_that_key_material_is_what_it_claims_to_be() {
    // when
    let two_active = problems_after(|tree| {
        (0..2).for_each(|index| row(tree, "oidcSigningKeys", index).put("status", text("ACTIVE")))
    });
    let made_up_kid = problems_after(|tree| row(tree, "oidcSigningKeys", 0).put("kid", text("made-up")));
    let swapped_oidc = problems_after(|tree| {
        let other = tree.rows("oidcSigningKeys")[1].get("privateKeyPkcs8").unwrap().clone();
        row(tree, "oidcSigningKeys", 0).put("privateKeyPkcs8", other);
    });
    let unreadable_oidc = problems_after(|tree| row(tree, "oidcSigningKeys", 0).put("privateKeyPkcs8", text("AAAA")));
    let swapped_saml = problems_after(|tree| {
        let other = tree.rows("oidcSigningKeys")[0].get("privateKeyPkcs8").unwrap().clone();
        row(tree, "samlSigningKeys", 0).put("privateKeyPkcs8", other);
    });
    let saml_fingerprint = problems_after(|tree| row(tree, "samlSigningKeys", 0).put("fingerprint", text("00:11")));
    let saml_unreadable = problems_after(|tree| row(tree, "samlSigningKeys", 0).put("pemCertificate", text("junk")));
    let sp_fingerprint = problems_after(|tree| row(tree, "samlSpCertificates", 0).put("fingerprint", text("00:11")));
    // then
    assert_eq!(two_active, ["OIDC signing keys: exactly one must be ACTIVE, found 2"]);
    assert_eq!(
        made_up_kid,
        ["OIDC signing key 'made-up': kid is not the RFC 7638 thumbprint of its public key"]
    );
    assert_eq!(swapped_oidc.len(), 1);
    assert!(
        swapped_oidc[0].ends_with(": private key does not match its public key"),
        "{swapped_oidc:?}"
    );
    assert!(
        unreadable_oidc[0].contains(": key material is not readable ("),
        "{unreadable_oidc:?}"
    );
    assert_eq!(
        swapped_saml,
        ["application 'wiki': SAML signing key certificate does not match its private key"]
    );
    assert_eq!(
        saml_fingerprint,
        ["application 'wiki': SAML signing key fingerprint is not its certificate's"]
    );
    assert!(saml_unreadable[0].starts_with("application 'wiki': SAML signing key is not readable ("));
    assert_eq!(
        sp_fingerprint,
        ["application 'wiki': SP certificate fingerprint '00:11' is not its certificate's"]
    );
}

#[test]
fn should_refuse_values_the_app_cannot_read_back() {
    // when
    let status = problems_after(|tree| row(tree, "samlSigningKeys", 0).put("status", text("active")));
    let instant = problems_after(|tree| row(tree, "users", 0).put("insertedAt", text("yesterday")));
    // then
    assert_eq!(
        status,
        ["SamlSigningKey.status 'active' is not one of ACTIVE, NEXT, RETIRED"]
    );
    assert_eq!(instant, ["User.insertedAt 'yesterday' is not an ISO-8601 instant"]);
}

#[test]
fn should_read_instants_as_java_does() {
    for readable in [
        "2026-10-01T09:00:00Z",
        "2026-09-25T10:20:21.810808753Z",
        "2026-10-01T09:00:00.5Z",
        "2026-10-01t09:00:00z",
        "2026-10-01T09:00:00+02:00",
        "2026-10-01T09:00:00-02:00",
    ] {
        assert!(is_instant(readable), "{readable}");
    }
    for unreadable in [
        "yesterday",
        "",
        "2026-10-01",
        "2026-10-01T09:00Z",
        "2026-10-01 09:00:00Z",
        "2026-10-01T09:00:00",
        "2026-13-01T09:00:00Z",
        "2026-10-01T09:00:00.Z",
        "2026-10-01T09:00:00.0123456789Z",
    ] {
        assert!(!is_instant(unreadable), "{unreadable}");
    }
}

#[test]
fn should_report_every_problem_at_once_with_the_hosts_last() {
    // given
    let mut tree = tree_of(&seeded());
    row(&mut tree, "groupMemberships", 0).put("user", text("u-ghost"));
    row(&mut tree, "groups", 3).put("name", text("All"));
    row(&mut tree, "samlSigningKeys", 0).put("status", text("active"));
    let bundle = Bundle::read(&file_of(&tree)).unwrap();
    // when
    let found = problems(&bundle, |host| {
        Some(format!(
            "custom domain '{host}' belongs to another organization on this node"
        ))
    });
    // then
    assert_eq!(
        found,
        [
            "group membership of 'All' refers to user 'u-ghost', which is not in this backup",
            "group membership refers to group 'Engineering', which is not in this backup",
            "application group access refers to group 'Engineering', which is not in this backup",
            "SCIM scope group refers to group 'Engineering', which is not in this backup",
            "group name 'All' appears more than once",
            "SamlSigningKey.status 'active' is not one of ACTIVE, NEXT, RETIRED",
            "custom domain 'login.acme.test' belongs to another organization on this node",
        ]
    );
}

// ---- age -------------------------------------------------------------------------------------------------------

const JSON: &[u8] = b"{\"format\":\"idp-org-export\"}";

#[test]
fn should_decrypt_what_was_encrypted_to_the_matching_key() {
    // given
    let pair = KeyPair::generate();
    // when
    let file = age::encrypt(JSON, &pair.recipient).unwrap();
    // then
    assert!(age::is_encrypted(&file));
    assert!(!age::is_encrypted(JSON));
    assert_eq!(age::decrypt(&file, &pair.identity).unwrap(), JSON);
    assert!(pair.recipient.value().starts_with("age1") && pair.recipient.value().len() == 62);
    assert!(pair.identity.starts_with("AGE-SECRET-KEY-1") && pair.identity.len() == 74);
}

#[test]
fn should_write_the_header_the_age_format_describes() {
    // given
    let pair = KeyPair::generate();
    // when
    let file = age::encrypt(JSON, &pair.recipient).unwrap();
    // then
    let header = String::from_utf8_lossy(&file[..200]);
    let lines: Vec<&str> = header.split('\n').collect();
    assert_eq!(lines[0], "age-encryption.org/v1");
    assert!(
        lines[1].starts_with("-> X25519 ") && lines[1].len() == 10 + 43,
        "{}",
        lines[1]
    );
    assert_eq!(lines[2].len(), 43);
    assert!(lines[3].starts_with("--- ") && lines[3].len() == 4 + 43, "{}", lines[3]);
    let header_length = lines[..4].iter().map(|line| line.len() + 1).sum::<usize>();
    assert_eq!(file.len(), header_length + 16 + JSON.len() + 16);
}

#[test]
fn should_carry_payloads_of_every_chunk_shape() {
    // given
    let pair = KeyPair::generate();
    for length in [0, 1, 64 * 1024 - 1, 64 * 1024, 64 * 1024 + 1, 200_000] {
        let plaintext: Vec<u8> = (0..length).map(|i| (i % 251) as u8).collect();
        // when
        let file = age::encrypt(&plaintext, &pair.recipient).unwrap();
        // then
        assert_eq!(
            age::decrypt(&file, &pair.identity).unwrap(),
            plaintext,
            "{length} bytes"
        );
    }
}

#[test]
fn should_explain_a_file_encrypted_to_another_key() {
    // given
    let file = age::encrypt(JSON, &KeyPair::generate().recipient).unwrap();
    // when
    let refused = age::decrypt(&file, &KeyPair::generate().identity).unwrap_err();
    // then
    assert_eq!(refused.to_string(), age::DIFFERENT_KEY);
}

#[test]
fn should_reject_a_damaged_file() {
    // given
    let pair = KeyPair::generate();
    let file = age::encrypt(&vec![7; 70_000], &pair.recipient).unwrap();
    let flipped = |at: usize| {
        let mut damaged = file.clone();
        damaged[at] ^= 1;
        damaged
    };
    let header_end = file.windows(4).position(|w| w == b"--- ").unwrap() + 48;
    let whole_chunk_gone = &file[..header_end + 16 + 64 * 1024 + 16];
    for damaged in [
        &file[..file.len() - 5],
        &file[..header_end + 10],
        &file[..header_end],
        &file[..40],
        whole_chunk_gone,
        &flipped(file.len() - 1),
        &flipped(header_end + 20),
        &flipped(header_end - 2),
        &flipped(30),
    ] {
        // when
        let refused = age::decrypt(damaged, &pair.identity).unwrap_err().to_string();
        // then
        assert!(
            refused.starts_with("The encrypted backup is damaged and cannot be decrypted: ")
                || refused == age::DIFFERENT_KEY,
            "{refused}"
        );
    }
    let truncated = age::decrypt(&file[..file.len() - 5], &pair.identity)
        .unwrap_err()
        .to_string();
    assert!(truncated.starts_with("The encrypted backup is damaged"), "{truncated}");
}

#[test]
fn should_reject_armored_files() {
    // given
    let armored = b"-----BEGIN AGE ENCRYPTED FILE-----\nYWdl\n-----END AGE ENCRYPTED FILE-----\n";
    // when
    let refused = age::decrypt(armored, &KeyPair::generate().identity).unwrap_err();
    // then
    assert!(age::is_encrypted(armored));
    assert!(refused.to_string().contains("without -a"));
}

#[test]
fn should_accept_a_pasted_recipient_with_surrounding_whitespace() {
    // given: the key the age documentation shows
    let documented = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
    let own = KeyPair::generate().recipient;
    // when
    let parsed = Recipient::parse(&format!("  {}\n", own.value())).unwrap();
    // then
    assert_eq!(parsed, own);
    assert_eq!(Recipient::parse(documented).unwrap().value(), documented);
}

#[test]
fn should_reject_something_that_is_not_an_age_recipient() {
    // given
    let valid = KeyPair::generate().recipient.value().to_string();
    let mistyped = format!("{}{}", &valid[..20], if &valid[20..21] == "q" { "p" } else { "q" }) + &valid[21..];
    let identity = KeyPair::generate().identity;
    // when
    let refusal = |raw: &str| Recipient::parse(raw).unwrap_err().to_string();
    // then
    assert_eq!(refusal("age1qx"), "Not an age X25519 public key: 'age1qx'");
    assert_eq!(refusal(""), "Not an age X25519 public key: ''");
    assert!(refusal("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA").starts_with("Not an age X25519 public key: 'ssh-ed25519 "));
    assert_eq!(
        refusal(&mistyped),
        format!("Not an age X25519 public key: '{}…'", &mistyped[..24])
    );
    assert_eq!(
        refusal(&valid.to_uppercase()),
        format!("Not an age X25519 public key: '{}…'", &valid.to_uppercase()[..24])
    );
    assert!(refusal(&identity).starts_with("Not an age X25519 public key: 'AGE-SECRET-KEY-1"));
    assert!(refusal(&"age1".repeat(30)).ends_with("…'"));
    assert_eq!(
        age::recipient_shape::RULES,
        ["is_short_enough", "starts_with_age1", "is_an_x25519_key"]
    );
}

// ---- tables ----------------------------------------------------------------------------------------------------

fn parameters(sql: &str) -> Vec<String> {
    let mut found = Vec::new();
    for piece in sql.split(':').skip(1) {
        let name: String = piece.chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
        if !name.is_empty() {
            found.push(format!(":{name}"));
        }
    }
    found
}

/// `(table, columns)` of an `INSERT INTO table (a, b) ...`.
fn inserted(sql: &str) -> (String, Vec<String>) {
    let rest = sql.strip_prefix("INSERT INTO ").unwrap();
    let (table, rest) = rest.split_once(" (").unwrap();
    let columns = rest.split_once(')').unwrap().0;
    let clean = |column: &str| column.trim().trim_matches('"').to_string();
    (table.to_string(), columns.split(',').map(clean).collect())
}

#[test]
fn should_bind_every_field_of_every_section_and_select_a_column_for_each() {
    // given an empty, migrated org database
    let dir = tempfile::tempdir().unwrap();
    // when / then
    tenancy::build_org_file(&dir.path().join("probe.db"), |tx| {
        for table in tables().into_iter().chain([&ORGANIZATION]) {
            let fields = table.fields();
            let mut expected: Vec<String> = Vec::new();
            for (name, kind) in &fields {
                match (kind, table.secret) {
                    (Kind::Sealed | Kind::SealedText, Some((_, dek, ciphertext))) => {
                        expected.extend([dek.to_string(), ciphertext.to_string()])
                    }
                    (Kind::Sealed | Kind::SealedText, None) => {
                        panic!("{} seals without a key", table.section)
                    }
                    _ => expected.push(format!(":{name}")),
                }
            }
            if table.section == "organization" {
                expected.extend([":slug".to_string(), ":plan".to_string()]);
            }
            let (mut bound, mut wanted) = (parameters(table.insert), expected.clone());
            bound.sort();
            wanted.sort();
            assert_eq!(bound, wanted, "parameters of {}", table.section);
            assert_eq!(
                tx.prepare(table.insert)?.parameter_count(),
                expected.len(),
                "{}",
                table.section
            );
            let sealed = fields
                .iter()
                .filter(|(_, kind)| matches!(kind, Kind::Sealed | Kind::SealedText))
                .count();
            assert_eq!(
                tx.prepare(table.select)?.column_count(),
                fields.len() + sealed,
                "{}",
                table.section
            );
        }
        Ok(())
    })
    .unwrap();
}

/// Runtime or node-bound state a backup deliberately leaves behind (Java BundleTables.EXCLUDED_TABLES).
const EXCLUDED_TABLES: [&str; 32] = [
    "databasechangelog",
    "databasechangeloglock",
    "symmetric_cryptographic_key",
    "user_tokens",
    "session_activity",
    "mail_log",
    "mail_throttle_override",
    "oidc_authorization_codes",
    "oidc_refresh_tokens",
    "oidc_consents",
    "oidc_sessions",
    "consumed_saml_request_ids",
    "federated_sp_sessions",
    "slo_cascades",
    "application_auth_events",
    "scim_external_users",
    "scim_sp_groups",
    "scim_jobs",
    "backup_events",
    "import_keys",
    "security_events",
    "mfa_totp_devices",
    "mfa_backup_code_sets",
    "mfa_backup_codes",
    "mfa_webauthn_credentials",
    "mfa_challenges",
    "device_authorizations",
    "api_grants",
    "api_grant_tokens",
    "api_usage",
    "delegations",
    "delegation_events",
];

/// Columns left behind: slug and plan are the target's; each user's own progress towards a second factor stays
/// like the factors themselves; SCIM sync state, and `group_tag`, which is minted afresh.
const EXCLUDED_COLUMNS: [(&str, &[&str]); 4] = [
    ("organization", &["slug", "plan"]),
    ("users", &["two_step_deadline", "two_step_skipped_at"]),
    (
        "scim_connections",
        &[
            "verified_at",
            "last_test_status",
            "last_test_detail",
            "last_test_transcript",
            "paused_since",
            "pause_reason",
            "last_reconcile_at",
            "drift_summary",
            "group_tag",
        ],
    ),
    ("scim_scope_groups", &["sp_name", "sp_group_id"]),
];

/// A new org column fails the build until someone decides whether a backup carries it.
#[test]
fn should_cover_every_column_of_the_org_schema_and_claim_only_columns_that_exist() {
    // given
    let dir = tempfile::tempdir().unwrap();
    let mut claimed: HashMap<String, Vec<String>> = tables()
        .into_iter()
        .chain([&ORGANIZATION])
        .map(|table| inserted(table.insert))
        .collect();
    for (table, columns) in EXCLUDED_COLUMNS {
        claimed
            .entry(table.to_string())
            .or_default()
            .extend(columns.iter().map(|column| column.to_string()));
    }
    // when
    let schema: Vec<(String, String)> = tenancy::build_org_file(&dir.path().join("probe.db"), |tx| {
        all(
            tx,
            "SELECT m.name, c.name FROM sqlite_master m JOIN pragma_table_info(m.name) c
             WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%'",
            [],
        )
    })
    .unwrap();
    // then
    let covers = |table: &str, column: &str| {
        column == "id"
            || EXCLUDED_TABLES.contains(&table.to_lowercase().as_str())
            || claimed
                .get(table)
                .is_some_and(|columns| columns.iter().any(|c| c == column))
    };
    let uncovered: Vec<String> = schema
        .iter()
        .filter(|(table, column)| !covers(table, column))
        .map(|(t, c)| format!("{t}.{c}"))
        .collect();
    assert_eq!(uncovered, Vec::<String>::new(), "columns neither exported nor excluded");
    let exists = |table: &str, column: &str| schema.iter().any(|(t, c)| t == table && c == column);
    let unknown: Vec<String> = claimed
        .iter()
        .flat_map(|(table, columns)| columns.iter().map(move |column| (table, column)))
        .filter(|(table, column)| !exists(table, column))
        .map(|(table, column)| format!("{table}.{column}"))
        .collect();
    assert_eq!(
        unknown,
        Vec::<String>::new(),
        "columns the sections name that the schema does not have"
    );
}

#[test]
fn should_keep_the_gates_in_javas_order_with_the_budget_of_wrong_passwords_before_the_password() {
    assert_eq!(
        may_export::RULES,
        [
            "password_attempts_are_left",
            "password_is_correct",
            "plaintext_is_acknowledged",
            "not_exported_a_minute_ago"
        ]
    );
    assert_eq!(
        may_import::RULES,
        [
            "asker_is_an_owner",
            "password_attempts_are_left",
            "password_is_correct",
            "slug_is_confirmed",
            "a_file_is_chosen",
            "file_is_within_the_limit",
            "not_imported_five_minutes_ago"
        ]
    );
}

#[test]
fn should_let_one_pass_per_interval_and_count_a_recorded_one_only() {
    // given
    let throttle = Throttle::every(Duration::from_secs(60));
    let (org, other) = (Path::new("/data/orgs/acme.db"), Path::new("/data/orgs/other.db"));
    let now = Ts::parse("2026-10-02T09:14:00Z").unwrap();
    // when / then
    assert!(throttle.is_open(org, now));
    assert!(throttle.is_open(org, now), "asking records nothing");
    assert!(throttle.pass(org, now));
    assert!(!throttle.pass(org, now.plus(Duration::from_secs(59))));
    assert!(throttle.pass(other, now));
    assert!(throttle.pass(org, now.plus(Duration::from_secs(60))));
    throttle.record(other, now.plus(Duration::from_secs(100)));
    assert!(!throttle.is_open(other, now.plus(Duration::from_secs(159))));
}

#[test]
fn should_find_a_missing_blob_among_tens_of_thousands_without_comparing_each_with_each() {
    // given: 30,000 blobs, each referenced once, and one reference to a blob that is not there
    let name = |number: u32| Val::Bytes(crypto::sha256(&number.to_be_bytes()).to_vec());
    let mut bundle = Bundle::read(seeded().as_bytes()).unwrap();
    let rows_of = |bundle: &mut Bundle, section: &str, rows: Vec<Vec<Val>>| {
        let sections = bundle.sections.iter_mut();
        sections
            .filter(|candidate| candidate.table.section == section)
            .for_each(|found| found.rows = rows.clone());
    };
    let files = (0..30_000).map(|n| vec![name(n), Val::Bytes(Vec::new())]);
    let references = (0..=30_000).map(|n| vec![Val::Text("e-1".into()), Val::Int(1), name(n)]);
    rows_of(&mut bundle, "blobFiles", files.collect());
    rows_of(&mut bundle, "entryVersionBlobs", references.collect());
    let started = std::time::Instant::now();
    // when
    let missing = missing_blob(&bundle).map(|sha256| sha256.map(<[u8]>::to_vec));
    // then
    let took = started.elapsed();
    assert_eq!(missing.flatten().map(Val::Bytes), Some(name(30_000)));
    assert!(took < Duration::from_millis(500), "took {took:?}");
}
