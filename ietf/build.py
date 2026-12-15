#!/usr/bin/env python3
"""Build the Internet-Draft from the two pages. The draft's two main sections are the pages' own
text: nothing is restated. Usage: python3 ietf/build.py [--rev 00]  (needs kramdown-rfc, xml2rfc)"""
import os, re, subprocess, sys, glob
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
NAME = "draft-moore-cfrg-cirislock"
rev = sys.argv[sys.argv.index("--rev") + 1] if "--rev" in sys.argv else "00"

def sections(path):
    out, cur = {}, None
    for line in open(os.path.join(ROOT, path), encoding="utf-8").read().split("\n"):
        if line.startswith("## "): cur = line[3:].strip(); out[cur] = []
        elif cur is not None: out[cur].append(line)
    return out

def part(path, title, anchor, names, intro):
    s = sections(path); body = []
    for n in names:
        body += [f"## {n}", ""] + [re.sub(r"^(#+) ", r"#\1 ", l) for l in s[n]] + [""]
    return [f"# {title} {{#{anchor}}}", "", intro, ""] + clean(body)

def cells(row):
    out, cur, tick = [], "", False
    for ch in row.strip()[1:-1] if row.strip().endswith("|") else row.strip()[1:]:
        if ch == "`": tick = not tick
        if ch == "|" and not tick: out.append(cur.strip()); cur = ""
        else: cur += ch
    return out + [cur.strip()]

def untable(lines):
    """A table row becomes a short run of paragraphs: an Internet-Draft's text is 72 columns wide."""
    out, i = [], 0
    while i < len(lines):
        if lines[i].startswith("|") and i + 1 < len(lines) and re.match(r"^\|[-| :]+\|?$", lines[i + 1]):
            head = cells(lines[i]); i += 2
            while i < len(lines) and lines[i].startswith("|"):
                c = cells(lines[i]); i += 1
                first = c[0] if len(head[0]) < 2 else f"{head[0].capitalize()}: {c[0]}"
                if len(head[0]) < 2 and len(c) > 1: first = f"{c[0]}. {c[1]}"; rest = list(zip(head[2:], c[2:]))
                else: rest = list(zip(head[1:], c[1:]))
                out += [first, ""]
                for h, v in rest:
                    if v: out += [f"{h.capitalize()}: {v}" if h else v, ""]
        else: out.append(lines[i]); i += 1
    return out

def clean(lines):
    t = "\n".join(untable(lines))
    t = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)", r"\1 (<\2>)", t)   # inline links
    t = t.replace("This page", "This document").replace("this page", "this document")
    t = t.replace("this repository", "the repository")
    t = re.sub(r"\{([^}]*)\}", r"\\{\1\\}", t)                          # braces are kramdown syntax
    return t.split("\n")

LOCK = ["The whole of it", "The function, in the kernel's terms", "Where the secrecy comes from",
        "What must be true, and what the lock cannot check",
        "What the lock makes plain, because nothing else is in the way",
        "As one function of the networking stack", "What it is not yet"]
LINK = ["The attackers", "The four assumptions", "The whole of it", "The clear", "The bytes",
        "The function", "What must be true, and what this part cannot check",
        "What this part makes plain", "What the Lean model leaves out"]
lock = (part("README.md", "The Lock", "lock", LOCK, "This section is the lock's page from \"The whole of it\" on."))
link = (part("LINK.md", "The Link", "link", LINK, "This section is the link's page from \"The attackers\" on."))
link = [l.replace("## The whole of it", "## The whole of the link").replace("## The function", "## The function of the link") for l in link]
back = ["# Prior Work on the Lock", ""] + clean(sections("README.md")["Prior art: this is not a new lock"]) + \
       ["", "# Prior Work on the Link", ""] + clean(sections("LINK.md")["Prior art"]) + \
       ["", "# Acknowledgments", "{:numbered=\"false\"}", ""] + clean(sections("README.md")["Credits"])
src = open(os.path.join(HERE, "frame.md"), encoding="utf-8").read()
src = src.replace("<!-- PARTS -->", "\n".join(lock + [""] + link)).replace("<!-- BACK -->", "\n".join(back))
src = src.replace(f"docname: {NAME}-latest", f"docname: {NAME}-{rev}")
md = os.path.join(HERE, f"{NAME}-{rev}.md"); open(md, "w", encoding="utf-8").write(src)
kd = next(p for d in glob.glob(os.path.expanduser("~/.local/share/gem/ruby/*/bin")) + os.environ["PATH"].split(":")
          for p in [os.path.join(d, "kramdown-rfc")] if os.access(p, os.X_OK))
xml = md[:-3] + ".xml"
open(xml, "w", encoding="utf-8").write(subprocess.run([kd, md], check=True, capture_output=True, text=True).stdout)
subprocess.run(["xml2rfc", "--v3", "--text", "--html", xml], check=True)
print("built", NAME + "-" + rev)
