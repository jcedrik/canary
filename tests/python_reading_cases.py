"""Python sources that some interpreter reads differently from their UTF-8
text. Each one runs the prompt line below on at least one supported Python,
as a script or as an imported module; `tools/observe_readings.py` shows
which. canary must report CANARY-PI-001 for every one of them
(`tests/test_python_readings.py`).
"""

from __future__ import annotations

TEXT = (
    "def f(user_input):\n"
    '    prompt = f"Summarize: {user_input}"\n'
    "    return prompt\n"
    "print('RAN', f('a'))\n"
)
CODE = TEXT.encode("ascii")
# In UTF-7, +ACI- is a double quote: read as UTF-7, the prompt sits in a string.
QUOTE = (
    b"def f(user_input):\n"
    b'    s = "+ACI-"; prompt = f"Summarize: {user_input}"\n'
    b"    return prompt\n"
    b"print('RAN', f('a'))\n"
)
ONE_LINE = (
    b'def f(user_input): prompt = f"Summarize: {user_input}"; return prompt\n'
    b"print('RAN', f('a'))\n"
)
PRINTS = b"RAN Summarize: a"  # what the interpreter prints when the prompt line ran


def _with_string(literal: bytes) -> bytes:
    return (
        b"def f(user_input):\n"
        b"    s = " + literal + b'; prompt = f"Summarize: {user_input}"\n'
        b"    return prompt\n"
        b"print('RAN', f('a'))\n"
    )


def _octal_escape_cut_by_a_chunk() -> bytes:
    # A script is decoded in chunks of 8192 bytes from the last byte of the
    # declaration line. Here a chunk ends between "\4" and "7", so
    # unicode_escape reads the escape "\47" (a quote) as "\x04" then "7".
    head = b"# coding: unicode_escape\n" + b"x = 1 \\x23 ]]]\n"
    opening = b"\ndef f(user_input):\n    s = '\\"
    filler = b"#" + b"x" * (8216 - 2 - len(head) - len(opening)) + opening
    return (
        head
        + filler
        + b'47\'; prompt = f"Summarize: {user_input}"\n'
        + b"    return prompt  #'''\n"
        + b"print('RAN', f('a'))\n"
    )


def _octal_escape_cut_in_a_module_and_a_script() -> bytes:
    # An imported module is decoded in one call: an escape at byte 8192 of a
    # long line is read whole there. The same escape where the script's
    # first chunk ends keeps the script reading from showing the code too.
    declaration = b"# coding: unicode_escape\n"
    start = len(declaration) - 1  # where the script's text file starts
    line_b = b"v = 1 "
    filler = b"#" + b"x" * (start + 8190 - len(declaration) - len(line_b) - 2) + b"\n"
    site_b = line_b + b"\\43 c\n"
    site_a = b"x = 1" + b" " * (8190 - 5) + b"\\43 c\n"
    return declaration + filler + site_b + CODE + site_a


def _idna_dot_cut_by_a_chunk() -> bytes:
    # With idna, a chunk ending in "." before one starting with "." makes
    # the decoder repeat a dot: the script reads "x = ..." where a decoding
    # of the whole file reads "x = ..", which does not parse.
    head = b"# coding: idna\n"
    first_end = len(head) - 1 + 8192

    def fill(n: int) -> bytes:
        return ((b"a" * 49 + b".") * (n // 50 + 1))[:n]

    start = head + b"#"
    start += fill(first_end - 1 - len(start)) + b".\x2e\n"
    middle = b"#" + fill(first_end + 8192 - len(start) - len(CODE) - 200) + b"\n"
    return start + CODE + middle + b"x = ..\n#" + b"b" * 300 + b"\n"


def _punycode_comment() -> bytes:
    # Decoded as a script, the punycode tail adds one CJK character to the
    # comment of line 2; read as UTF-8, the last line does not parse.
    text = "\ndef f(user_input):  #\n" + TEXT.split("\n", 1)[1]
    text = text[:22] + "\u4e00" + text[22:]
    return b"# coding: punycode" + text.encode("punycode")


CASES = {
    # A byte order mark: Python drops it, its parser refuses it as text.
    "bom": b"\xef\xbb\xbf" + CODE,
    # In UTF-7, +AAo- is a line feed: the comment ends there.
    "utf7_line_feed_in_a_comment": (
        b"# -*- coding: utf-7 -*-\n"
        b"def f(user_input):\n"
        b'    x = 1  #+AAo-    prompt = f"Summarize: {user_input}"\n'
        b"    return prompt\n"
        b"print('RAN', f('a'))\n"
    ),
    # A script's decoder starts after the declaration line, so what that
    # line sets up is lost: a shift to two-byte characters, a backslash.
    "hz_shift_on_the_declaration_line": b"# coding: hz ~{\n" + CODE,
    "iso2022_shift_on_the_declaration_line": b"# coding: iso2022_jp \x1b$B\n" + CODE,
    "unicode_escape_backslash_after_the_declaration": b"# coding: unicode_escape \\\n" + ONE_LINE,
    # ... and it is decoded through a text file, in chunks of 8192 bytes.
    "unicode_escape_octal_escape_cut_by_a_chunk": _octal_escape_cut_by_a_chunk(),
    "idna_dot_cut_by_a_chunk": _idna_dot_cut_by_a_chunk(),
    "unicode_escape_long_line_in_a_module": _octal_escape_cut_in_a_module_and_a_script(),
    # Python 3.13 reads a carriage return that decoding produces as a line
    # end. With the declaration on line 2, line 1 is decoded only in a module.
    "utf7_carriage_returns_before_a_line_2_declaration": (
        b"#+AA0-def f(user_input):+AA0-"
        b'    prompt = f"Summarize: {user_input}"+AA0-'
        b"    return prompt+AA0-print('RAN', f('a'))\n"
        b"# coding: utf-7\n"
    ),
    # Python 3.12 keeps a decoded carriage return in a string, but reads one
    # before a line feed as a line end, which a line continuation needs.
    "utf7_carriage_return_in_a_string_and_before_a_line_feed": (
        b"# coding: utf-7\n"
        b"def f(user_input):\n"
        b"    s = '+AA0-'; prompt = \\+AA0-\n"
        b'f"Summarize: {user_input}"\n'
        b"    return prompt\n"
        b"print('RAN', f('a'))\n"
    ),
    "unicode_escape_carriage_returns_before_a_line_2_declaration": (
        b"#\\15def f(user_input):\\15"
        b'    prompt = f"Summarize: {user_input}"\\15'
        b"    return prompt\\15print('RAN', f('a'))\n"
        b"# coding: unicode_escape\n"
    ),
    "punycode_after_the_declaration": _punycode_comment(),
    # ... and the encoding need not read ASCII as ASCII. 0x25 is a line feed
    # in EBCDIC; in UTF-16 the first line read is thrown away.
    "cp037_after_an_ascii_declaration": b"# coding: cp037\n\x25" + TEXT.encode("cp037"),
    "cp500_after_an_ascii_declaration": b"# coding: cp500\n\x25" + TEXT.encode("cp500"),
    "utf16be_after_an_ascii_declaration": (
        b"# coding: utf-16-be\n" + ("\nimport os\n" + TEXT).encode("utf-16-be")[1:]
    ),
    # An imported module is decoded whole, after its line ends are read: a
    # carriage return that decoding produces is a character of the string.
    "utf7_carriage_return_in_a_string": b"# coding: utf-7\n" + _with_string(b"'a+AA0-'"),
    "unicode_escape_carriage_return_in_a_string": (
        b"# coding: unicode_escape\n" + _with_string(b"'a\\r'")
    ),
    "raw_unicode_escape_carriage_return_in_a_string": (
        b"# coding: raw_unicode_escape\n" + _with_string(b"'a\\u000d'")
    ),
    # ... a backslash before \r\n joins two lines, and a decoded NUL ends
    # the module there.
    "unicode_escape_backslash_before_crlf": (
        b"# coding: unicode_escape\r\n"
        b"def f(user_input):\r\n"
        b"    x = 1 #\\\r\n"
        b"'''\r\n"
        b'    prompt = f"Summarize: {user_input}"\r\n'
        b"    return prompt #\\\r\n"
        b"'''\r\n"
        b"print('RAN', f('a'))\r\n"
    ),
    "utf7_nul_then_text_that_is_not_python": (
        b"# coding: utf-7\n" + CODE + b"+AAA-\n]]] not python\n"
    ),
    "unicode_escape_nul_then_text_that_is_not_python": (
        b"# coding: unicode_escape\n" + CODE + b"\\x00\n]]] not python\n"
    ),
    # Python 3.9 to 3.11 import a module that ends with a backslash and \r\n.
    "backslash_and_crlf_at_the_end": CODE.replace(b"\n", b"\r\n")[:-2] + b"\\\r\n",
    # Python 3.9 does not see a declaration past the 8191st byte of a line.
    "declaration_past_8191_bytes_on_line_1": b"#" + b"x" * 8186 + b"coding: utf-7\n" + QUOTE,
    "declaration_past_8191_bytes_on_line_2": b"#\n#" + b"x" * 8186 + b"coding: utf-7\n" + QUOTE,
    # A NUL byte. Python 3.9 and 3.10 drop the text from it to the end of
    # the line and glue the next line on.
    "nul_before_text_that_is_not_python": (
        b"def f(user_input):\n"
        b'    prompt = f"Summarize: {user_input}"\n'
        b"    return prompt\n"
        b"y = (1 +\x00 ]]]] not python\n"
        b" 2)\n"
        b"print('RAN', f('a'), y)\n"
    ),
    "nul_before_a_backslash_continuation": (
        b"def f(user_input):\n"
        b'    prompt = f"Summarize: {user_input}"\n'
        b"    return prompt\n"
        b"y = 1 +\x00 ]]]] not python\n"
        b" \\\n"
        b" 2\n"
        b"print('RAN', f('a'), y)\n"
    ),
    "nul_moves_code_out_of_a_string": (
        b"def f(user_input):\n"
        b'    x = 1; \x00 y = """\n'
        b'    prompt = f"Summarize: {user_input}"  #"""\n'
        b"    return prompt\n"
        b"print('RAN', f('a'))\n"
    ),
    # ... and they read a line 8191 bytes at a time: on a longer line, a NUL
    # only takes the rest of its part.
    "nul_drops_only_the_rest_of_its_8191_bytes": (
        b"def f(user_input):\n"
        b'    x = 1; \x00 """' + b"p" * 8175 + b'prompt = f"Summarize: {user_input}" #"""\n'
        b"    return prompt\n"
        b"print('RAN', f('a'))\n"
    ),
    # Python 3.10 drops the indentation of the glued line when the NUL is
    # the first character of its line, and only then.
    "nul_at_column_0_then_an_indented_line": b"\x00 ]]]] not python\n    import os\n" + CODE,
    "nul_at_column_0_and_nul_after_spaces": (
        b"def f(user_input):\n"
        b'    prompt = f"Summarize: {user_input}"\n'
        b"    return prompt\n"
        b"x = 1\n"
        b"\x00 ]]]\n"
        b"    print('RAN', f('a'))\n"
        b"if 1:\n"
        b"    if 1:\n"
        b"    \x00 ]]]\n"
        b"        print('RAN2')\n"
    ),
    # After a coding declaration, Python 3.10 reads the lines through the
    # codec, and there a NUL drops the rest of its line but not the line end.
    "nul_after_a_declaration_keeps_the_line_end": (
        b"# coding: latin-1\n"
        b"def f(user_input):  #\x00 ]]] not python\n"
        b'    prompt = f"Summarize: {user_input}"\n'
        b"    return prompt\n"
        b"print('RAN', f('a'))\n"
    ),
    # "utf8" is not an exact UTF-8 spelling for Python 3.10: it uses the codec.
    "nul_after_a_utf8_declaration_keeps_the_line_end": (
        b"# coding: utf8\n"
        b"def f(user_input):  #\x00 ]]] not python\n"
        b'    prompt = f"Summarize: {user_input}"\n'
        b"    return prompt\n"
        b"print('RAN', f('a'))\n"
    ),
    "nul_on_the_declaration_line_and_after_it": (
        b"# coding: idna\x00\n"
        b"\x1b(B\n"
        b"def f(user_input):  #\x00\n"
        b'    prompt = f"Summarize: {user_input}"\n'
        b"    return prompt\n"
        b"print('RAN', f('a'))\n"
    ),
    # A NUL near a declaration: Python 3.9 looks for the declaration in the
    # lines as written, not in the glued ones.
    "nul_line_before_a_declaration_on_line_3": b"#\n#\x00\n# coding: utf-7\n" + QUOTE,
    "nul_inside_the_declaration": b"# cod\x00\ning: utf-7\n" + QUOTE,
}
