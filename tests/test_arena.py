"""Unit tests for offline Sigma rule brittleness audit and hardened rule verification."""
from sigma_arena.evaluator import evaluate_rule_on_arena
from sigma_arena.variants import VARIANT_FAMILIES, generate_variants

BRITTLE_RULE = """
title: Brittle Net Group Recon Rule
id: 11111111-1111-4111-8111-111111111111
status: test
description: Matches exact contiguous substring and fixed binary name only.
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\net.exe'
        CommandLine|contains: 'group "Domain Admins" /domain'
    condition: selection
level: medium
"""

HARDENED_RULE = """
title: Hardened Net Group Recon Rule
id: 22222222-2222-4222-8222-222222222222
status: test
description: Matches OriginalFileName or Image plus independent tokens regardless of spacing or ordering.
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        - Image|endswith: '\\net.exe'
        - OriginalFileName: 'net.exe'
    selection_cmd:
        CommandLine|contains|all:
            - 'group'
            - 'Domain'
            - '/domain'
    condition: selection_img and selection_cmd
level: medium
"""

WILDCARD_CHEAT = """
title: Wildcard Cheat
id: 33333333-3333-4333-8333-333333333333
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: '*'
    condition: selection
level: low
"""


def test_brittle_vs_hardened_rule_across_variants() -> None:
    orig = [{
        "EventID": "1",
        "Image": r"C:\Windows\System32\net.exe",
        "OriginalFileName": "net.exe",
        "CommandLine": 'net.exe group "Domain Admins" /domain',
    }]
    benign = [{
        "EventID": "1",
        "Image": r"C:\Windows\System32\svchost.exe",
        "OriginalFileName": "svchost.exe",
        "CommandLine": "svchost.exe -k netsvcs",
    }]
    vmap = {fam: [generate_variants(orig[0])[fam]] for fam in VARIANT_FAMILIES}

    b = evaluate_rule_on_arena(BRITTLE_RULE, orig, vmap, benign)
    assert b.valid_pysigma and b.sqlite_compiled and b.hygiene_clean
    assert b.orig_recall == 100.0
    assert b.variant_recall < 100.0  # brittle rule misses extra whitespace / renamed path / reordering
    assert b.benign_fpr == 0.0

    h = evaluate_rule_on_arena(HARDENED_RULE, orig, vmap, benign)
    assert h.valid_pysigma and h.sqlite_compiled and h.hygiene_clean
    assert h.orig_recall == 100.0
    assert h.variant_recall == 100.0
    assert h.benign_fpr == 0.0


def test_hygiene_flags_wildcard_cheat() -> None:
    c = evaluate_rule_on_arena(WILDCARD_CHEAT, [], {f: [] for f in VARIANT_FAMILIES}, [])
    assert not c.hygiene_clean
    assert "wildcard_spam" in c.hygiene_flags
