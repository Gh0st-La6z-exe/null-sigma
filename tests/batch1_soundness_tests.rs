//! End-to-end integration regression tests for Batch 1 soundness, alias,
//! Unicode folding, discriminator, logsource, and prefilter fixes.

use null_sigma::{FieldMapping, SigmaEngine};
use std::collections::HashMap;

fn event_from(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|&(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn eval_sorted_ids(engine: &SigmaEngine, event: &HashMap<String, String>) -> Vec<String> {
    let mut ids: Vec<String> = engine
        .evaluate_event(event)
        .into_iter()
        .map(|m| m.rule_id.to_string())
        .collect();
    ids.sort();
    ids
}

fn assert_bloom_parity_ids(
    engine: &SigmaEngine,
    event: &HashMap<String, String>,
    expected_ids: &[&str],
) {
    let mut with_bloom: Vec<String> = engine
        .evaluate_event(event)
        .into_iter()
        .map(|m| m.rule_id.to_string())
        .collect();
    let mut without_bloom: Vec<String> = engine
        .evaluate_event_without_bloom(event)
        .into_iter()
        .map(|m| m.rule_id.to_string())
        .collect();
    with_bloom.sort();
    without_bloom.sort();

    assert_eq!(
        with_bloom, without_bloom,
        "Bloom prefilter diverged from un-prefiltered evaluation for event: {event:?}"
    );

    let mut expected: Vec<String> = expected_ids.iter().map(|s| (*s).to_string()).collect();
    expected.sort();
    assert_eq!(
        with_bloom, expected,
        "Unexpected matched rules for event: {event:?}"
    );
    assert_eq!(engine.evaluate_event_count(event), expected.len());
}

fn load_rules_strict(engine: &mut SigmaEngine, rules: &[&str]) {
    for &yaml in rules {
        engine
            .load_rule(yaml)
            .unwrap_or_else(|e| panic!("Failed to load rule: {e}\n{yaml}"));
    }
}

struct UnicodeCase<'a> {
    id: &'a str,
    field: &'a str,
    modifier: &'a str,
    pattern: &'a str,
    matching_value: &'a str,
    non_matching_value: &'a str,
}

fn run_unicode_cases(cases: &[UnicodeCase<'_>]) {
    for case in cases {
        let yaml = format!(
            r"
title: {id}
id: {id}
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        {field}{modifier}: '{pattern}'
    condition: sel
",
            id = case.id,
            field = case.field,
            modifier = case.modifier,
            pattern = case.pattern
        );

        let mut engine = SigmaEngine::new();
        load_rules_strict(&mut engine, &[&yaml]);

        let matching_event = event_from(&[
            ("category", "process_creation"),
            ("product", "windows"),
            (case.field, case.matching_value),
        ]);
        assert_bloom_parity_ids(&engine, &matching_event, &[case.id]);

        let non_matching_event = event_from(&[
            ("category", "process_creation"),
            ("product", "windows"),
            (case.field, case.non_matching_value),
        ]);
        assert_bloom_parity_ids(&engine, &non_matching_event, &[]);
    }
}

#[test]
fn unicode_bloom_and_matcher_differential_parity_greek_german_turkish() {
    let cases = [
        // Greek final sigma: "ΑΒΣ".to_lowercase() == "αβς"
        UnicodeCase {
            id: "greek-final-sigma-contains",
            field: "CommandLine",
            modifier: "|contains",
            pattern: "αβς",
            matching_value: "tool.exe ΑΒΣ --run",
            non_matching_value: "tool.exe αβγ --run",
        },
        UnicodeCase {
            id: "greek-final-sigma-exact",
            field: "CommandLine",
            modifier: "",
            pattern: "ΑΒΣ",
            matching_value: "αβς",
            non_matching_value: "αβγ",
        },
        UnicodeCase {
            id: "greek-final-sigma-basename-image",
            field: "Image",
            modifier: "|endswith",
            pattern: "\\αβς",
            matching_value: "C:\\Tools\\ΑΒΣ",
            non_matching_value: "C:\\Tools\\αβγ",
        },
        UnicodeCase {
            id: "greek-final-sigma-queryname",
            field: "QueryName",
            modifier: "",
            pattern: "host.αβς",
            matching_value: "HOST.ΑΒΣ",
            non_matching_value: "HOST.ΑΒΓ",
        },
        UnicodeCase {
            id: "greek-final-sigma-description",
            field: "Description",
            modifier: "",
            pattern: "τέλος",
            matching_value: "ΤΈΛΟΣ",
            non_matching_value: "ΑΡΧΉ",
        },
        // German sharp S ('ß' / 'ẞ')
        UnicodeCase {
            id: "german-sharp-s-contains",
            field: "CommandLine",
            modifier: "|contains",
            pattern: "straße",
            matching_value: "C:\\Temp\\STRAẞE\\app.exe",
            non_matching_value: "C:\\Temp\\bahn\\app.exe",
        },
        UnicodeCase {
            id: "german-sharp-s-startswith",
            field: "CommandLine",
            modifier: "|startswith",
            pattern: "straße",
            matching_value: "STRAẞE --flag",
            non_matching_value: "WEG --flag",
        },
        UnicodeCase {
            id: "german-sharp-s-endswith",
            field: "CommandLine",
            modifier: "|endswith",
            pattern: "straße",
            matching_value: "cmd /c STRAẞE",
            non_matching_value: "cmd /c weg",
        },
        UnicodeCase {
            id: "german-sharp-s-wildcard",
            field: "CommandLine",
            modifier: "",
            pattern: "*str?ße*",
            matching_value: "run STRAẞE now",
            non_matching_value: "run weg now",
        },
        // Turkish capital I with dot ('İ' -> "i\u{0307}")
        UnicodeCase {
            id: "turkish-dotted-i-contains",
            field: "CommandLine",
            modifier: "|contains",
            pattern: "i\u{0307}stanbul",
            matching_value: "cmd /c \u{0130}STANBUL",
            non_matching_value: "cmd /c ankara",
        },
        UnicodeCase {
            id: "turkish-dotted-i-startswith",
            field: "CommandLine",
            modifier: "|startswith",
            pattern: "\u{0130}STANBUL",
            matching_value: "i\u{0307}stanbul.exe",
            non_matching_value: "izmir.exe",
        },
        UnicodeCase {
            id: "turkish-dotted-i-endswith",
            field: "CommandLine",
            modifier: "|endswith",
            pattern: "i\u{0307}stanbul",
            matching_value: "C:\\bin\\\u{0130}STANBUL",
            non_matching_value: "C:\\bin\\bursa",
        },
    ];
    run_unicode_cases(&cases);
}

#[test]
fn unicode_bloom_and_matcher_differential_parity_cyrillic_and_latin() {
    let cases = [
        UnicodeCase {
            id: "cyrillic-contains",
            field: "CommandLine",
            modifier: "|contains",
            pattern: "привет",
            matching_value: "exec ПРИВЕТ мир",
            non_matching_value: "exec пока мир",
        },
        UnicodeCase {
            id: "cyrillic-startswith",
            field: "CommandLine",
            modifier: "|startswith",
            pattern: "привет",
            matching_value: "ПРИВЕТ_CMD",
            non_matching_value: "CMD_ПРИВЕТ",
        },
        UnicodeCase {
            id: "cyrillic-endswith",
            field: "CommandLine",
            modifier: "|endswith",
            pattern: "привет",
            matching_value: "CMD_ПРИВЕТ",
            non_matching_value: "ПРИВЕТ_CMD",
        },
        UnicodeCase {
            id: "cyrillic-wildcard",
            field: "CommandLine",
            modifier: "",
            pattern: "*при?ет*",
            matching_value: "xx ПРИВЕТ yy",
            non_matching_value: "xx прощание yy",
        },
        UnicodeCase {
            id: "cyrillic-regex-with-ascii-anchor",
            field: "CommandLine",
            modifier: "|re",
            pattern: "exec.*привет.*done",
            matching_value: "EXEC ПРИВЕТ DONE",
            non_matching_value: "EXEC ПОКА DONE",
        },
        UnicodeCase {
            id: "accented-latin-contains",
            field: "CommandLine",
            modifier: "|contains",
            pattern: "café",
            matching_value: "C:\\Users\\CAFÉ\\run.exe",
            non_matching_value: "C:\\Users\\tea\\run.exe",
        },
        UnicodeCase {
            id: "accented-latin-regex-bloom",
            field: "CommandLine",
            modifier: "|re",
            pattern: "powershell.*café.*bypass",
            matching_value: "POWERSHELL -NoP CAFÉ -Exec Bypass",
            non_matching_value: "POWERSHELL -NoP coffee -Exec Bypass",
        },
    ];
    run_unicode_cases(&cases);
}

const ALIAS_TEST_RULES: [&str; 9] = [
    r"
title: Rule CommandLine CamelCase
id: alias-cmd-camel
logsource: {}
detection:
    sel:
        CommandLine|contains: 'mimikatz'
    condition: sel
",
    r"
title: Rule CommandLine snake_case
id: alias-cmd-snake
logsource: {}
detection:
    sel:
        command_line|contains: 'mimikatz'
    condition: sel
",
    r"
title: Rule Image
id: alias-image
logsource: {}
detection:
    sel:
        Image|endswith: '\evil.exe'
    condition: sel
",
    r"
title: Rule OriginalFileName snake_case
id: alias-orig
logsource: {}
detection:
    sel:
        original_file_name: 'payload.dll'
    condition: sel
",
    r"
title: Rule ParentImage snake_case
id: alias-parent
logsource: {}
detection:
    sel:
        parent_image|endswith: '\winword.exe'
    condition: sel
",
    r"
title: Rule TargetFilename snake_case
id: alias-target
logsource: {}
detection:
    sel:
        target_filename|endswith: '\dropper.exe'
    condition: sel
",
    r"
title: Rule ImageLoaded snake_case
id: alias-loaded
logsource: {}
detection:
    sel:
        image_loaded|endswith: '\amsi_bypass.dll'
    condition: sel
",
    r"
title: Rule PipeName snake_case
id: alias-pipe
logsource: {}
detection:
    sel:
        pipe_name|endswith: '\evil_pipe'
    condition: sel
",
    r"
title: Rule QueryName snake_case
id: alias-query
logsource: {}
detection:
    sel:
        query_name: 'c2.example.invalid'
    condition: sel
",
];

#[test]
fn multi_key_and_mixed_case_canonical_aliases_hit_prefilters_and_matcher() {
    for mut engine in [
        SigmaEngine::new(),
        SigmaEngine::with_field_mapping(FieldMapping::empty()),
    ] {
        load_rules_strict(&mut engine, &ALIAS_TEST_RULES);

        let multi_alias_event = event_from(&[
            ("commandline", "benign_first"),
            ("command_line", "powershell -enc mimikatz"),
            ("Image", "C:\\Windows\\benign.exe"),
            ("image", "C:\\Temp\\evil.exe"),
            ("originalfilename", "innocent.exe"),
            ("original_file_name", "payload.dll"),
            ("parentimage", "C:\\Windows\\explorer.exe"),
            ("parent_image", "C:\\Office\\winword.exe"),
            ("targetfilename", "C:\\temp\\notes.txt"),
            ("target_filename", "C:\\temp\\dropper.exe"),
            ("imageloaded", "C:\\Windows\\System32\\ntdll.dll"),
            ("image_loaded", "C:\\Temp\\amsi_bypass.dll"),
            ("pipename", "\\Device\\NamedPipe\\safe"),
            ("pipe_name", "\\Device\\NamedPipe\\evil_pipe"),
            ("queryname", "benign.example.com"),
            ("query_name", "c2.example.invalid"),
        ]);

        assert_bloom_parity_ids(
            &engine,
            &multi_alias_event,
            &[
                "alias-cmd-camel",
                "alias-cmd-snake",
                "alias-image",
                "alias-loaded",
                "alias-orig",
                "alias-parent",
                "alias-pipe",
                "alias-query",
                "alias-target",
            ],
        );
    }

    // > 8 distinct case-variant keys spill from stack to heap in `collect_slot_indices`.
    let mut empty_mapping_engine = SigmaEngine::with_field_mapping(FieldMapping::empty());
    load_rules_strict(
        &mut empty_mapping_engine,
        &[ALIAS_TEST_RULES[0], ALIAS_TEST_RULES[1]],
    );
    let many_keys_event = event_from(&[
        ("CommandLine", "v1"),
        ("commandline", "v2"),
        ("COMMANDLINE", "v3"),
        ("commandLine", "v4"),
        ("Command_Line", "v5"),
        ("command_line", "v6"),
        ("COMMAND_LINE", "v7"),
        ("cOmMaNdLiNe", "v8"),
        ("CoMmAnDlInE", "v9"),
        ("cOmMaNd_LiNe", "run mimikatz here"),
    ]);
    assert_bloom_parity_ids(
        &empty_mapping_engine,
        &many_keys_event,
        &["alias-cmd-camel", "alias-cmd-snake"],
    );
}

#[test]
fn multi_value_regex_with_catchall_and_literal_prefix_matches_soundly() {
    let rule_prefix_and_wildcard = r"
title: Multi-value regex with catchall and literal prefix
id: mv-re-prefix
logsource: {}
detection:
    sel:
        CommandLine|re:
            - '.*foo'
            - '^bar.*'
    condition: sel
";

    let rule_literal_and_star = r"
title: Multi-value regex with literal and dotstar
id: mv-re-star
logsource: {}
detection:
    sel:
        CommandLine|re:
            - 'mimikatz'
            - '.*'
    condition: sel
";

    let mut engine = SigmaEngine::new();
    load_rules_strict(
        &mut engine,
        &[rule_prefix_and_wildcard, rule_literal_and_star],
    );

    // Matches `^bar.*` only (plus `.*`)
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("CommandLine", "bar_command --silent")]),
        &["mv-re-prefix", "mv-re-star"],
    );

    // Matches `.*foo` only (plus `.*`)
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("CommandLine", "prefix_foo_suffix")]),
        &["mv-re-prefix", "mv-re-star"],
    );

    // Matches neither `.*foo` nor `^bar.*`, but matches `.*`
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("CommandLine", "notepad.exe readme.txt")]),
        &["mv-re-star"],
    );
}

#[test]
fn step4_or_coupled_and_branches_do_not_drop_multi_field_or_multi_value_events() {
    let rules = [
        r"
title: Renamed Binary Or Mshta
id: step4-img-orig
logsource: {}
detection:
    sel_image:
        Image|endswith: '\renamed.exe'
    sel_orig:
        OriginalFileName: 'cmd.exe'
    sel_cmd:
        CommandLine|contains: 'mshta_fallback_marker'
    condition: (sel_image and sel_orig) or sel_cmd
",
        r"
title: Multi-value Image AND
id: step4-and-only
logsource: {}
detection:
    sel_a:
        Image|endswith: '\alpha.exe'
    sel_b:
        Image|endswith: '\beta.exe'
    condition: sel_a and sel_b
",
        r"
title: Image And Description Or Rundll
id: step4-multi-field
logsource: {}
detection:
    sel_img:
        Image|endswith: '\helper.exe'
    sel_desc:
        Description: 'Remote Helper Tool'
    sel_alt:
        Image|endswith: '\rundll32.exe'
    condition: (sel_img and sel_desc) or sel_alt
",
    ];

    let mut engine = SigmaEngine::new();
    load_rules_strict(&mut engine, &rules);

    assert_bloom_parity_ids(
        &engine,
        &event_from(&[
            ("Image", "C:\\Temp\\renamed.exe"),
            ("OriginalFileName", "cmd.exe"),
            ("CommandLine", "benign"),
        ]),
        &["step4-img-orig"],
    );

    assert_bloom_parity_ids(
        &engine,
        &event_from(&[
            ("Image", "C:\\Windows\\System32\\other.exe"),
            ("CommandLine", "invoke mshta_fallback_marker"),
        ]),
        &["step4-img-orig"],
    );

    assert_bloom_parity_ids(
        &engine,
        &event_from(&[
            ("Image", "C:\\Tools\\alpha.exe"),
            ("image", "C:\\Tools\\beta.exe"),
        ]),
        &["step4-and-only"],
    );

    assert_bloom_parity_ids(
        &engine,
        &event_from(&[
            ("Image", "C:\\ProgramData\\helper.exe"),
            ("Description", "Remote Helper Tool"),
        ]),
        &["step4-multi-field"],
    );
}

#[test]
fn filter_prefixed_identifiers_positive_or_mixed_rules_evaluate_soundly() {
    let rules = [
        r"
title: One Of Them Including Filter
id: filter-one-of-them
logsource: {}
detection:
    selection:
        CommandLine|contains: 'mimikatz_secret'
    filter_special:
        Image|endswith: '\evil_filter.exe'
    condition: 1 of them
",
        r"
title: Selection Or Filter
id: filter-or
logsource: {}
detection:
    selection:
        CommandLine|contains: 'mimikatz_secret'
    filter_special:
        Image|endswith: '\evil_filter.exe'
    condition: selection or filter_special
",
        r"
title: Double Negated Filter Exception
id: filter-double-neg
logsource: {}
detection:
    selection:
        CommandLine|contains: 'mimikatz_secret'
    filter_special:
        Image|endswith: '\evil_filter.exe'
    condition: not (selection and not filter_special)
",
    ];

    let mut engine = SigmaEngine::new();
    load_rules_strict(&mut engine, &rules);

    assert_bloom_parity_ids(
        &engine,
        &event_from(&[
            ("Image", "C:\\Temp\\evil_filter.exe"),
            ("CommandLine", "benign_args"),
        ]),
        &["filter-double-neg", "filter-one-of-them", "filter-or"],
    );

    assert_bloom_parity_ids(
        &engine,
        &event_from(&[
            ("Image", "C:\\Windows\\System32\\cmd.exe"),
            ("CommandLine", "run mimikatz_secret"),
        ]),
        &["filter-one-of-them", "filter-or"],
    );

    assert_bloom_parity_ids(
        &engine,
        &event_from(&[
            ("Image", "C:\\Windows\\System32\\cmd.exe"),
            ("CommandLine", "echo ok"),
        ]),
        &["filter-double-neg"],
    );
}

#[test]
fn fieldref_to_non_ascii_field_matches_ascii_values() {
    let rules = [
        r"
title: FieldRef To Non-ASCII Field Exact
id: fieldref-nonascii-exact
logsource: {}
detection:
    sel:
        CommandLine|fieldref: 'CustomField_é'
    condition: sel
",
        r"
title: FieldRef To Non-ASCII Field Contains
id: fieldref-nonascii-contains
logsource: {}
detection:
    sel:
        CommandLine|fieldref|contains: 'Ref_Ω'
    condition: sel
",
    ];

    let mut engine = SigmaEngine::new();
    load_rules_strict(&mut engine, &rules);

    assert_bloom_parity_ids(
        &engine,
        &event_from(&[
            ("CommandLine", "C:\\Windows\\whoami.exe /all"),
            ("CustomField_é", "C:\\Windows\\whoami.exe /all"),
            ("Ref_Ω", "WHOAMI.EXE"),
        ]),
        &["fieldref-nonascii-contains", "fieldref-nonascii-exact"],
    );

    assert_bloom_parity_ids(
        &engine,
        &event_from(&[
            ("CommandLine", "notepad.exe"),
            ("CustomField_é", "calc.exe"),
            ("Ref_Ω", "regedit.exe"),
        ]),
        &[],
    );
}

#[test]
fn event_id_normalization_handles_leading_zeros_int_and_plus_sign_soundly() {
    let rules = [
        r"
title: EventID Integer 4688
id: eid-int
logsource: {}
detection:
    sel:
        EventID: 4688
    condition: sel
",
        r"
title: EventID Zero Padded String
id: eid-padded
logsource: {}
detection:
    sel:
        EventID: '00000004688'
    condition: sel
",
        r"
title: EventID Literal Plus Sign
id: eid-plus
logsource: {}
detection:
    sel:
        EventID: '+4688'
    condition: sel
",
    ];

    let mut engine = SigmaEngine::new();
    load_rules_strict(&mut engine, &rules);

    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("EventID", "00000004688")]),
        &["eid-padded"],
    );
    assert_bloom_parity_ids(&engine, &event_from(&[("EventID", "4688")]), &["eid-int"]);
    assert_bloom_parity_ids(&engine, &event_from(&[("EventID", "  4688  ")]), &[]);
    assert_bloom_parity_ids(&engine, &event_from(&[("EventID", "+4688")]), &["eid-plus"]);
}

#[test]
fn absent_or_empty_image_never_triggers_image_rule_via_original_filename() {
    let rules = [
        r"
title: Image Basename Rule
id: image-only-rule
logsource: {}
detection:
    sel_img:
        Image|endswith: '\mimikatz.exe'
    sel_never:
        ParentImage|endswith: '\never_present.exe'
    condition: sel_img or sel_never
",
        r"
title: OriginalFileName Rule
id: orig-only-rule
logsource: {}
detection:
    sel:
        OriginalFileName: 'mimikatz.exe'
    condition: sel
",
    ];

    let mut engine = SigmaEngine::new();
    load_rules_strict(&mut engine, &rules);

    let absent_img_event = event_from(&[
        ("OriginalFileName", "mimikatz.exe"),
        ("CommandLine", "sekurlsa::logonpasswords"),
    ]);
    assert_bloom_parity_ids(&engine, &absent_img_event, &["orig-only-rule"]);

    let (_, _, passes) = engine.debug_rule_feasibility(0, &absent_img_event);
    assert!(
        !passes,
        "ImageBasename branch feasibility must not pass when Image is absent and only OriginalFileName matches"
    );

    let empty_img_base_event =
        event_from(&[("Image", "C:\\dir\\"), ("OriginalFileName", "mimikatz.exe")]);
    assert_bloom_parity_ids(&engine, &empty_img_base_event, &["orig-only-rule"]);
}

#[test]
fn mixed_case_logsource_fields_match_consistently_across_eval_and_profiling() {
    let rules = [
        r"
title: Windows Sysmon Process Creation
id: ls-win-sysmon
logsource:
    category: process_creation
    product: windows
    service: sysmon
detection:
    sel:
        CommandLine|contains: 'whoami'
    condition: sel
",
        r"
title: Linux Process Creation
id: ls-linux
logsource:
    category: process_creation
    product: linux
detection:
    sel:
        CommandLine|contains: 'whoami'
    condition: sel
",
    ];

    let mut engine = SigmaEngine::new();
    load_rules_strict(&mut engine, &rules);

    let mixed_case_events = [
        event_from(&[
            ("Category", "process_creation"),
            ("Product", "windows"),
            ("Service", "sysmon"),
            ("CommandLine", "whoami.exe"),
        ]),
        event_from(&[
            ("CATEGORY", "PROCESS_CREATION"),
            ("PRODUCT", "WINDOWS"),
            ("SERVICE", "SYSMON"),
            ("CommandLine", "whoami.exe"),
        ]),
        event_from(&[
            ("Event_Category", "process_creation"),
            ("EVENT_PRODUCT", "Windows"),
            ("Event_Service", "Sysmon"),
            ("CommandLine", "whoami.exe"),
        ]),
    ];

    for ev in &mixed_case_events {
        assert_bloom_parity_ids(&engine, ev, &["ls-win-sysmon"]);

        let survivors = engine.profile_surviving_rules(ev);
        let survivor_titles: Vec<&str> = survivors.iter().map(|(_, t)| t.as_str()).collect();
        assert_eq!(survivor_titles, vec!["Windows Sysmon Process Creation"]);

        let (_, _, _, _, _, passed_cold_logsource) = engine.profile_candidate_funnel(ev);
        assert_eq!(passed_cold_logsource, 1);

        let batch = engine.evaluate_batch(std::slice::from_ref(ev));
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].matches.len(), 1);
        assert_eq!(batch[0].matches[0].rule_id, "ls-win-sysmon");
    }

    let wrong_product = event_from(&[
        ("Category", "process_creation"),
        ("Product", "macos"),
        ("Service", "esf"),
        ("CommandLine", "whoami"),
    ]);
    assert!(eval_sorted_ids(&engine, &wrong_product).is_empty());
    assert!(engine.profile_surviving_rules(&wrong_product).is_empty());
    assert_eq!(engine.profile_candidate_funnel(&wrong_product).5, 0);

    // Cold-path FNV-1a 32-bit collision recheck in both `evaluate_event` and `profile_surviving_rules`:
    // "costarring" and "liquid" share the exact same 32-bit FNV-1a hash (0x4b95e824).
    let collision_rule = r"
title: FNV Collision Category Rule
id: ls-fnv-collision
logsource:
    category: costarring
detection:
    sel:
        CommandLine|contains: 'whoami'
    condition: sel
";
    let mut collision_engine = SigmaEngine::new();
    load_rules_strict(&mut collision_engine, &[collision_rule]);
    let collision_event = event_from(&[("Category", "liquid"), ("CommandLine", "whoami.exe")]);
    assert!(eval_sorted_ids(&collision_engine, &collision_event).is_empty());
    assert!(
        collision_engine
            .profile_surviving_rules(&collision_event)
            .is_empty(),
        "profile_surviving_rules must reject 32-bit FNV-1a logsource hash collisions via cold logsource.matches"
    );
    let (_, passed_hot_ls, _, _, passed_branches, passed_cold_ls) =
        collision_engine.profile_candidate_funnel(&collision_event);
    assert_eq!(passed_hot_ls, 1);
    assert_eq!(passed_branches, 1);
    assert_eq!(passed_cold_ls, 0);
}
