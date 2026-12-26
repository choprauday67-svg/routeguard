import json

from routeguard.leaks import TestObject, find_foreign_markers, new_marker
from routeguard.planner import TestUser

ANNA, BEN = TestUser("anna", "buyer"), TestUser("ben", "buyer")
ANNAS, BENS = TestObject(ANNA, "rg_aaaa"), TestObject(BEN, "rg_bbbb")
BOTH = [ANNAS, BENS]


def test_someone_elses_marker_is_found():
    assert find_foreign_markers("notes: rg_aaaa, rg_bbbb", ANNA, BOTH) == [BENS]


def test_your_own_marker_is_fine():
    assert find_foreign_markers("notes: rg_aaaa", ANNA, BOTH) == []


def test_every_marker_is_foreign_to_a_visitor():
    assert find_foreign_markers("rg_aaaa rg_bbbb", None, BOTH) == BOTH


def test_a_marker_inside_other_text_is_found():
    assert find_foreign_markers('{"a":[{"b":"x-rg_bbbb-y"}]}', ANNA, BOTH) == [BENS]


def test_all_of_someone_elses_objects_are_returned():
    second = TestObject(BEN, "rg_cccc")
    assert find_foreign_markers("rg_cccc rg_bbbb", ANNA, [*BOTH, second]) == [BENS, second]


def test_nothing_to_find():
    assert find_foreign_markers("", ANNA, BOTH) == []
    assert find_foreign_markers("rg_bbbb", ANNA, []) == []


def test_new_markers_differ_and_survive_escaping():
    markers = {new_marker() for _ in range(100)}
    assert len(markers) == 100
    assert all(
        json.dumps(marker) == f'"{marker}"' and marker.replace("_", "").isalnum() for marker in markers
    )
