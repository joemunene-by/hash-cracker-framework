from hashcracker.mutations import (
    append_years,
    capitalise_all,
    capitalise_first,
    common_suffixes,
    leet_speak,
    mutate,
    reverse_word,
)


def test_capitalise_first_skips_already_upper():
    assert list(capitalise_first("Password")) == []
    assert list(capitalise_first("password")) == ["Password"]


def test_capitalise_all():
    assert list(capitalise_all("password")) == ["PASSWORD"]


def test_reverse_word():
    assert list(reverse_word("abc")) == ["cba"]
    assert list(reverse_word("aa")) == []  # palindrome yields nothing


def test_common_suffixes_contains_bang():
    assert "hello!" in list(common_suffixes("hello"))


def test_leet_speak_yields_variants():
    variants = set(leet_speak("cat"))
    assert "c@t" in variants
    assert "c@7" in variants  # fully-substituted (a→@, t→7)


def test_append_years_includes_2020():
    assert "admin2020" in list(append_years("admin"))


def test_mutate_includes_original_first():
    gen = mutate("hello")
    assert next(iter(gen)) == "hello"


def test_mutate_hits_common_password():
    # "Password123" should appear somewhere in the mutation stream for "password".
    assert "Password123" in set(mutate("password"))
