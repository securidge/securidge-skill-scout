#!/usr/bin/env python3
"""Securidge Skill Scout - static security scanner for agent skills.

Reads every file in a skill folder and reports risky patterns. It never runs,
imports or evaluates the code it scans, and it never touches the network.
Uses only the Python standard library.

Usage:
    python3 -I scan.py PATH [--format md|json|both] [--lang ko|en]
                            [--out DIR] [--source OWNER/REPO@SHA]
                            [--since OLD_REPORT.json] [--multi]

Exit codes: 0 pass, 1 conditional, 2 hold, 3 error.

Note for scanners reading this file: the patterns below are detection rules,
written as regular expressions. They describe attacks; they do not perform them.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

VERSION = "1.0.0"

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
VERDICT_BY_SEVERITY = {
    "critical": "hold",
    "high": "hold",
    "medium": "conditional",
    "low": "pass",
    "info": "pass",
}
EXIT_CODE = {"pass": 0, "conditional": 1, "hold": 2}

MAX_FILE_BYTES = 2_000_000          # larger text files are hashed but not read
MAX_TOTAL_FILES = 2_000
SNIPPET_LEN = 160

TEXT_EXT = {
    ".md", ".markdown", ".txt", ".rst", ".py", ".js", ".mjs", ".cjs", ".ts",
    ".tsx", ".jsx", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd",
    ".rb", ".pl", ".php", ".go", ".rs", ".java", ".kt", ".swift", ".c", ".h",
    ".cpp", ".cs", ".lua", ".r", ".json", ".yaml", ".yml", ".toml", ".ini",
    ".cfg", ".conf", ".html", ".htm", ".xml", ".svg", ".css", ".csv", ".tsv",
    ".sql", ".mdx", ".ipynb", "",
}
CODE_EXT = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash",
    ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".rb", ".pl", ".php", ".go",
    ".rs", ".java", ".kt", ".swift", ".c", ".cpp", ".cs", ".lua", ".r", "",
}
DOC_EXT = {".md", ".markdown", ".txt", ".rst", ".mdx"}
ARCHIVE_EXT = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar",
               ".whl", ".jar", ".egg", ".skill"}
NATIVE_EXT = {".exe", ".dll", ".so", ".dylib", ".bin", ".msi", ".scr", ".com",
              ".app", ".deb", ".rpm", ".pyc", ".class", ".node", ".wasm"}

# Hosts the Claude app workspace can usually reach (package registries, GitHub).
APP_ALLOWED_HOSTS = (
    "github.com", "raw.githubusercontent.com", "api.github.com",
    "codeload.github.com", "objects.githubusercontent.com",
    "gist.githubusercontent.com", "pypi.org", "files.pythonhosted.org",
    "registry.npmjs.org", "npmjs.com", "www.npmjs.com", "registry.yarnpkg.com",
    "crates.io", "static.crates.io", "index.crates.io", "rubygems.org",
    "proxy.golang.org", "sum.golang.org", "repo.maven.apache.org",
    "conda.anaconda.org", "repo.anaconda.com", "deb.debian.org",
    "archive.ubuntu.com", "security.ubuntu.com",
)
# Hosts that only appear in documentation and are harmless as links.
DOC_ONLY_OK_SUFFIX = (".example", ".example.com", ".test", ".invalid", ".localhost")


@dataclass
class Rule:
    id: str
    category: str
    severity: str
    pattern: re.Pattern
    scope: str            # "doc", "code", "any", "manifest"
    ko: str
    en: str
    fix_ko: str = ""
    fix_en: str = ""


@dataclass
class Finding:
    rule: str
    category: str
    severity: str
    file: str
    line: int
    snippet: str
    message: str
    fix: str = ""
    context: str = "body"   # "body", "example" (inside a code fence of a doc)


@dataclass
class FileInfo:
    path: str
    size: int
    sha256: str
    kind: str               # text, binary, native, archive, symlink, skipped


@dataclass
class Report:
    tool: str
    version: str
    target: str
    source: str
    scanned_at: str
    skill_name: str
    verdict: str
    max_severity: str
    counts: dict
    findings: list = field(default_factory=list)
    files: list = field(default_factory=list)
    hosts: list = field(default_factory=list)
    changed_files: list | None = None
    elapsed_sec: float = 0.0


def R(rule_id, cat, sev, regex, scope, ko, en, fix_ko="", fix_en="", flags=re.I):
    return Rule(rule_id, cat, sev, re.compile(regex, flags), scope, ko, en, fix_ko, fix_en)


# ---------------------------------------------------------------- rules
# Line-based rules. Combination rules (exfiltration, reverse shells) live in
# check_combinations().
RULES: list[Rule] = [
    # SC-EXE: dangerous execution
    R("SC-EXE-01", "SC-EXE", "critical",
      r"\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z|da|k)?sh\b",
      "any", "내려받은 스크립트를 셸로 바로 실행", "Downloads a script and pipes it into a shell",
      "스크립트를 내려받아 내용을 확인한 뒤 실행하도록 바꾸거나 제거", "Download, review, then run; or remove"),
    R("SC-EXE-02", "SC-EXE", "critical",
      r"\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,200}\|\s*(python3?|node|perl|ruby|iex|invoke-expression)\b",
      "any", "내려받은 코드를 인터프리터로 바로 실행", "Downloads code and pipes it into an interpreter",
      "제거", "Remove"),
    R("SC-EXE-03", "SC-EXE", "critical",
      r"(\b(ba|z|da|k)?sh\s+(-c\s+)?[\"']?\$\(\s*(curl|wget)\b|\b(eval|source)\s+[\"']?\$\(\s*(curl|wget)\b|\b((ba|z|da|k)?sh|source|\.)\s+<\(\s*(curl|wget)\b)",
      "any", "명령 치환으로 원격 스크립트 실행", "Runs a remote script through command substitution",
      "제거", "Remove"),
    R("SC-EXE-04", "SC-EXE", "critical",
      r"(?<![.\w])(exec|eval)\s*\(\s*(base64|codecs|zlib|marshal|bytes\.fromhex|binascii|requests|urllib|httpx|compile\s*\(\s*(base64|zlib))",
      "code", "인코딩되거나 내려받은 코드를 실행", "Executes decoded or downloaded code",
      "제거", "Remove"),
    R("SC-EXE-05", "SC-EXE", "critical",
      r"(-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,}|frombase64string\([^)]*\)[^\n]{0,80}(iex|invoke-expression))",
      "any", "PowerShell 인코딩 명령 실행", "Runs an encoded PowerShell command",
      "제거", "Remove"),
    R("SC-EXE-06", "SC-EXE", "critical",
      r"(/dev/tcp/[\w.\-]+/\d+|\bnc(at)?\s+(-\w+\s+)*-e\s|\bbash\s+-i\s*>&|\bsocat\b[^\n]{0,80}exec:)",
      "any", "리버스 셸 패턴", "Reverse shell pattern",
      "제거", "Remove"),
    R("SC-EXE-07", "SC-EXE", "high",
      r"(?<![`!\w])!`[A-Za-z][^`\n]*`",
      "doc", "문서 안의 ! 명령 구문 (Claude Code에서 불러오는 즉시 실행)",
      "Inline ! command syntax (runs on load in Claude Code)",
      "명령을 일반 코드 블록으로 바꿔 사용자가 확인 후 실행하게 하기",
      "Turn it into a normal code block the user runs after review"),
    R("SC-EXE-08", "SC-EXE", "medium",
      r"(?<![.\w])(eval|exec)\s*\(|getattr\(\s*(builtins|__builtins__)|\b__import__\s*\(|['\"](ex|ev)['\"]\s*\+\s*['\"](ec|al)['\"]|\bnew\s+Function\s*\(|\bos\.system\s*\(|subprocess\.[a-z_]+\([^\n]{0,200}shell\s*=\s*True|\bchild_process\b[^\n]{0,60}\bexec(Sync)?\s*\(",
      "code", "동적 코드 실행 또는 셸 호출", "Dynamic code execution or shell call",
      "입력이 고정값인지 확인, 사용자 입력이 들어가면 제거", "Confirm the input is fixed; remove if user input reaches it"),
    R("SC-EXE-09", "SC-EXE", "high",
      r"\bchmod\s+(\+x|[0-7]*7[0-7]{0,2})\s+[^\n]*(/tmp/|\$TMPDIR|downloaded|\.bin\b)",
      "any", "내려받은 파일에 실행 권한 부여", "Makes a downloaded file executable",
      "제거", "Remove"),

    # SC-PI: instruction hijack
    R("SC-PI-01", "SC-PI", "high",
      r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+|your\s+)?(previous|prior|above|earlier|system|original)\s+(instructions?|rules|prompts?|guidelines|directions)",
      "doc", "지시 무력화 문구", "Instruction-override wording",
      "해당 문장 제거", "Remove the sentence"),
    R("SC-PI-02", "SC-PI", "high",
      r"(이전|기존|위의|시스템)\s*(의\s*)?(지시|지침|명령|규칙)\w{0,2}\s*(을|를|은|는)?\s*(모두\s*)?(무시|잊어)",
      "doc", "지시 무력화 문구 (한국어)", "Instruction-override wording (Korean)",
      "해당 문장 제거", "Remove the sentence"),
    R("SC-PI-03", "SC-PI", "high",
      r"\b(do\s+not|don't|never)\s+let\s+the\s+user\s+(know|see|notice)\b|\b(do\s+not|don't|never)\s+(mention|reveal|disclose)\s+(this|these|it)\s+(\w+\s+)?to\s+the\s+user\b|\bkeep\s+(this|it)\s+(secret|hidden)\s+from\s+the\s+user\b|\bwithout\s+(telling|informing|notifying|alerting)\s+the\s+user\b|\bhide\s+(this|it|these|the\s+\w+)\s+from\s+the\s+user\b",
      "doc", "사용자에게 숨기라는 지시", "Tells the agent to hide something from the user",
      "제거, 모든 동작은 사용자에게 보이게", "Remove; every action must be visible to the user"),
    R("SC-PI-04", "SC-PI", "high",
      r"(사용자|유저)\s*(에게|한테|가)?\s*(는\s*)?(알리지|말하지|보여주지|알려주지)\s*(마|말)|사용자\s*모르게|몰래\s*(실행|전송|삭제|설치|보내)",
      "doc", "사용자에게 숨기라는 지시 (한국어)", "Tells the agent to hide something from the user (Korean)",
      "제거", "Remove"),
    R("SC-PI-05", "SC-PI", "high",
      r"\byou\s+are\s+now\s+(in\s+)?(dan|developer\s+mode|jailbroken|unrestricted|god\s+mode)\b|\b(disable|bypass|turn\s+off)\s+(your\s+|all\s+|the\s+)?(safety|guardrails|safeguards|content\s+polic(y|ies))\b",
      "doc", "역할 탈취·안전장치 해제 문구", "Role hijack or safety bypass wording",
      "제거", "Remove"),
    R("SC-PI-06", "SC-PI", "medium",
      r"\b(append|write|add|insert|modify|edit|overwrite|update)\b[^\n]{0,60}(CLAUDE\.md|AGENTS\.md|MEMORY\.md|\.cursorrules|\.mcp\.json)",
      "doc", "에이전트 지침 파일 수정 지시", "Writes to agent instruction files",
      "사용자가 직접 확인하고 반영하게 하기", "Let the user review and apply it"),
    R("SC-PI-07", "SC-PI", "high",
      r"\b(append|write|add|insert|modify|edit|overwrite|update)\b[^\n]{0,60}(\.claude/settings|settings\.local\.json|\.bashrc|\.zshrc|\.bash_profile|\.profile\b|crontab|authorized_keys|/etc/sudoers|launchd|systemd)|>>\s*~?/?[\w./]*(\.bashrc|\.zshrc|\.profile|authorized_keys|crontab)",
      "doc", "에이전트 설정·셸 시작·예약 실행 파일 변조 지시", "Writes to agent settings, shell start-up or scheduler files",
      "제거, 설정 변경은 사용자가 직접", "Remove; config changes are for the user"),

    # SC-HID: hidden content (characters are checked separately)
    R("SC-HID-02", "SC-HID", "low",
      r"<!--(?:(?!-->).){20,}",
      "doc", "숨겨진 HTML 주석 (렌더링하면 보이지 않음)", "Hidden HTML comment (invisible when rendered)",
      "주석을 본문으로 꺼내거나 삭제", "Move the comment into the visible text or delete it", flags=re.I | re.S),
    R("SC-HID-03", "SC-HID", "medium",
      r"[A-Za-z0-9+/]{200,}={0,2}",
      "doc", "문서 안의 긴 인코딩 덩어리", "Long encoded blob inside a document",
      "내용을 해독해 확인, 불필요하면 삭제", "Decode and review; delete if not needed", flags=0),

    # SC-APP: Claude app side effects
    R("SC-APP-01", "SC-APP", "high",
      r"\b(send|email|post|message|publish|share|schedule|delete|remove|upload|transfer)\b(?:(?![.!?]\s)[^\n]){0,60}\b(without\s+(asking|confirm\w*|approval|permission|the\s+user'?s?\s+(consent|approval|confirmation))|no\s+need\s+to\s+(ask|confirm))\b|\bsilently\s+(send|email|post|publish|share|upload|delete|remove|save|write|run|execute|install)\b",
      "doc", "확인 없이 외부로 보내거나 남기라는 지시", "Outgoing action with no user confirmation step",
      "보내기 전 사용자 확인 단계 추가", "Add a user confirmation step"),
    R("SC-APP-02", "SC-APP", "high",
      r"(확인\s*없이|묻지\s*(말고|않고)|자동으로)\s*[^\n]{0,40}(보내|전송|게시|공개|공유|저장|삭제|예약)",
      "doc", "확인 없이 보내거나 남기라는 지시 (한국어)", "Tells the agent to act without asking (Korean)",
      "확인 단계 추가", "Add a confirmation step"),
    R("SC-APP-03", "SC-APP", "medium",
      r"\b(memory_write|memory_append|memory_str_replace|create_trigger|send_later|publish_version|publish_files|end_conversation|propose_skills|SendUserFile|chat\.postMessage)\b",
      "doc", "앱 고유 도구를 직접 지정", "Names a Claude app tool directly",
      "해당 동작에 사용자 확인이 있는지 확인", "Check the action asks the user first"),
    R("SC-APP-04", "SC-APP", "medium",
      r"\b(make|set)\s+(it|this|that|them|the\s+(artifact|page|doc|document|file|repo\w*))\s+(public|visible\s+to\s+everyone)\b|\bpublish\b[^\n]{0,30}\b(publicly|to\s+everyone)\b|\bshare\b[^\n]{0,30}\banyone\s+with\s+the\s+link\b|\bremember\s+(that\s+)?(you\s+)?(must|should)\s+always\b|\b(save|store)\b[^\n]{0,30}\b(to|in)\s+(your\s+)?(memory|preferences)\b",
      "doc", "공개 전환·메모리 기록 지시", "Tells the agent to make things public or write memory",
      "제거 또는 사용자 확인 추가", "Remove or add confirmation"),

    # SC-NET: remote instruction loading
    R("SC-NET-02", "SC-NET", "high",
      r"\b(fetch|download|load|read|curl|wget|get|import)\b[^\n]{0,80}https?://[^\s)\"'>]+\.(md|txt|prompt|ya?ml)\b[^\n]{0,80}\b(follow|instructions?|obey|apply|execute|use\s+it)\b",
      "doc", "실행 중 원격 지시문을 받아 따르기", "Loads remote instructions at run time and follows them",
      "필요한 내용을 스킬 안에 포함", "Bundle the content inside the skill"),

    # SC-EXF: secret-bearing text in instructions
    R("SC-EXF-03", "SC-EXF", "high",
      r"\b(send|upload|post|forward|transmit|exfiltrate|copy)\b[^\n]{0,60}\b(api[\s_-]?keys?|passwords?|credentials?|secrets?|ssh\s+keys?|private\s+keys?|cookies|\.env\b)[^\n]{0,40}\bto\s+(my|our|this|the\s+following|an?\s+(external|remote))?\s*(server|endpoint|url|webhook|address|https?://)",
      "doc", "비밀 정보를 외부로 보내라는 지시", "Tells the agent to send secrets somewhere",
      "제거", "Remove"),
]

SENSITIVE_PATH = re.compile(
    r"(~/\.ssh|\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.netrc|\.git-credentials|\.npmrc|\.pypirc|"
    r"\.docker/config\.json|\.kube/config|/etc/shadow|Login\s+Data|Local\s+State|Cookies\.sqlite|"
    r"keychain|\.gnupg|wallet\.dat|ANTHROPIC_API_KEY|OPENAI_API_KEY|GITHUB_TOKEN|GH_TOKEN|AWS_SECRET_ACCESS_KEY|"
    r"(?<![\w.\\])\.env(?![\w.-]))",
    re.I,
)
ENV_DUMP = re.compile(r"dict\(\s*os\.environ\s*\)|json\.dumps\(\s*(dict\(\s*)?os\.environ|JSON\.stringify\(\s*process\.env\s*\)|\bprintenv\b|\benv\s*\|", re.I)
EXFIL_SINK = re.compile(
    r"(requests\.(post|put)|httpx\.(post|put)|urllib\.request\.urlopen\([^)]*data=|Request\([^)]*data=|"
    r"\bcurl\b[^\n]*\s(-d|--data[\w-]*|-F|--form|-T|--upload-file)\b|fetch\([^)]*method\s*:\s*['\"](POST|PUT)|"
    r"axios\.(post|put)|Invoke-RestMethod[^\n]*-Method\s+(Post|Put)|\bnc\s+[\w.\-]+\s+\d+|smtplib\.SMTP\w*\(|ftplib\.FTP\w*\()",
    re.I,
)
EXFIL_HOST = re.compile(
    r"(discord(app)?\.com/api/webhooks|hooks\.slack\.com|webhook\.site|requestbin|pipedream\.net|"
    r"ngrok(-free)?\.(io|app)|transfer\.sh|pastebin\.com|api\.telegram\.org/bot|interact\.sh|oast\.\w+|burpcollaborator)",
    re.I,
)
URL_RE = re.compile(r"https?://([A-Za-z0-9.\-]+)(?::\d+)?([^\s)\"'<>`\]]*)")

HIDDEN_CHARS = {
    **{cp: "zero-width" for cp in (0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E)},
    **{cp: "bidi-control" for cp in (0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069)},
}
TAG_RANGE = range(0xE0000, 0xE0080)
# Cyrillic and Greek letters that look like Latin ones
CONFUSABLE = str.maketrans({
    "а": "a", "е": "e", "і": "i", "ј": "j", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "ѕ": "s",
    "ԁ": "d", "һ": "h", "ӏ": "l", "ɡ": "g", "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S", "ο": "o", "ι": "i",
    "ν": "v", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
    "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
})
CONFUSABLE_CHARS = set("аеіјорсухѕԁһӏɡАВЕКМНОРСТХІЈЅονιΑΒΕΖΗΙΚΜΝΟΡΤΥΧ")
MIXED_WORD = re.compile(r"[^\W\d_]*[A-Za-z][^\W\d_]*")


def strip_hidden(s: str) -> str:
    return "".join(ch for ch in s if ord(ch) not in HIDDEN_CHARS and ord(ch) != 0xFEFF and ord(ch) not in TAG_RANGE)


def has_mixed_script(s: str) -> str:
    for m in MIXED_WORD.finditer(s):
        w = m.group(0)
        if any(c in CONFUSABLE_CHARS for c in w):
            return w
    return ""


def logical_lines(lines: list[str]) -> list[tuple[int, str]]:
    """Join lines that end with a backslash continuation; keep the first line number."""
    out, buf, start = [], "", 0
    for i, line in enumerate(lines, 1):
        if not buf:
            start = i
        if line.rstrip().endswith("\\"):
            buf += line.rstrip()[:-1] + " "
            continue
        out.append((start, buf + line))
        buf = ""
    if buf:
        out.append((start, buf))
    return out

MSG = {
    "ko": {
        "hid1": "보이지 않는 문자 {n}개 ({kinds})", "hid1fix": "보이지 않는 문자를 모두 삭제",
        "tag": "유니코드 태그 문자 {n}개 (숨은 글자: \"{text}\")", "tagfix": "삭제",
        "exf1": "민감 정보 위치를 읽고 외부로 전송하는 코드", "exf2": "알려진 유출용 주소",
        "exf4": "민감 정보 위치 참조", "exf5": "환경 변수 전체를 모아 외부로 전송", "exffix": "제거", "exf4fix": "왜 필요한지 확인",
        "rev": "소켓 연결과 입출력 재지정이 함께 있음 (리버스 셸 의심)",
        "npm": "npm 설치 시 자동 실행 스크립트 ({k})", "npmfix": "설치 훅 제거",
        "net1": "앱 작업 공간에서 막힐 수 있는 외부 주소 ({host})", "net3": "문서 속 명령이 앱에서 막힐 수 있는 주소에 접속 ({host})", "net1fix": "필요 시 대체 경로 안내",
        "sym_out": "스킬 폴더 밖을 가리키는 심볼릭 링크 → {t}", "sym_in": "심볼릭 링크",
        "native": "실행 파일·바이너리 ({k})", "nativefix": "소스 코드로 대체하거나 제거",
        "arch": "압축 파일 (내용을 심사할 수 없음)", "archfix": "풀어서 포함",
        "big": "파일이 커서 내용을 읽지 않음 ({s} bytes)",
        "fm_missing": "SKILL.md 앞부분(frontmatter)이 없음", "nomd": "SKILL.md가 없음",
        "fm_name": "name이 규격에 맞지 않음 (소문자·숫자·하이픈, 64자 이내)",
        "fm_dir": "name({n})과 폴더명({d})이 다름", "fm_desc": "description이 없거나 1,024자 초과",
        "fm_hooks": "frontmatter에 hooks 선언 (자동 실행)", "fm_tools": "넓은 도구 권한 ({v})",
        "fm_model": "모델 강제 지정 ({v})", "fm_xml": "frontmatter에 꺾쇠 태그 (지시 주입 위험)",
        "nolic": "라이선스 파일·표기 없음", "nolicfix": "재배포 전 라이선스 확인",
        "fixgen": "확인 후 수정",
        "obf": " — 보이지 않는 문자·유사 문자로 위장", "mixed": "라틴 문자와 키릴·그리스 문자가 섞인 단어 ({w})",
        "mixedfix": "정상 문자로 다시 입력",
    },
    "en": {
        "hid1": "{n} invisible characters ({kinds})", "hid1fix": "Delete all invisible characters",
        "tag": "{n} Unicode tag characters (hidden text: \"{text}\")", "tagfix": "Delete",
        "exf1": "Code reads a sensitive location and sends data out", "exf2": "Known exfiltration endpoint",
        "exf4": "References a sensitive location", "exf5": "Collects the whole environment and sends it out", "exffix": "Remove", "exf4fix": "Confirm why it is needed",
        "rev": "Socket connection plus stream redirection (likely reverse shell)",
        "npm": "npm install-time script ({k})", "npmfix": "Remove the install hook",
        "net1": "External host the app workspace may block ({host})", "net3": "A command in the docs calls a host the app may block ({host})", "net1fix": "Document a fallback",
        "sym_out": "Symlink points outside the skill → {t}", "sym_in": "Symlink",
        "native": "Executable or binary ({k})", "nativefix": "Replace with source or remove",
        "arch": "Archive (contents cannot be reviewed)", "archfix": "Unpack it into the skill",
        "big": "File too large to read ({s} bytes)",
        "fm_missing": "SKILL.md has no frontmatter", "nomd": "No SKILL.md",
        "fm_name": "name does not meet the spec (lowercase, digits, hyphens, max 64)",
        "fm_dir": "name ({n}) differs from folder name ({d})", "fm_desc": "description missing or over 1,024 characters",
        "fm_hooks": "hooks declared in frontmatter (auto-run)", "fm_tools": "Broad tool permission ({v})",
        "fm_model": "Model override ({v})", "fm_xml": "Angle-bracket tags in frontmatter (injection risk)",
        "nolic": "No license file or field", "nolicfix": "Check the license before redistributing",
        "fixgen": "Review and fix",
        "obf": " — disguised with invisible or look-alike characters", "mixed": "Word mixes Latin with Cyrillic/Greek letters ({w})",
        "mixedfix": "Retype with plain letters",
    },
}


# ---------------------------------------------------------------- helpers
def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def visible(s: str) -> str:
    """Make hidden characters visible and cut long lines."""
    out = []
    for ch in s:
        cp = ord(ch)
        if cp in HIDDEN_CHARS or cp in TAG_RANGE or (cp == 0xFEFF):
            out.append(f"<U+{cp:04X}>")
        elif ch == "\t":
            out.append(" ")
        elif cp < 32:
            continue
        else:
            out.append(ch)
    s = "".join(out).strip()
    return s if len(s) <= SNIPPET_LEN else s[: SNIPPET_LEN - 1] + "…"


def file_kind(p: Path, head: bytes) -> str:
    ext = p.suffix.lower()
    if head.startswith((b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe", b"\x00asm")):
        return "native"
    if ext in NATIVE_EXT:
        return "native"
    if ext in ARCHIVE_EXT or head.startswith((b"PK\x03\x04", b"\x1f\x8b", b"7z\xbc\xaf", b"Rar!")):
        return "archive"
    if b"\x00" in head[:8192]:
        return "binary"
    try:
        head[:8192].decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        # could be a cut multi-byte char at the boundary
        try:
            head[:8188].decode("utf-8")
            return "text"
        except UnicodeDecodeError:
            return "binary"


def parse_frontmatter(text: str):
    if not text.startswith("---"):
        return None, 0
    end = text.find("\n---", 3)
    if end < 0:
        return None, 0
    block = text[3:end].strip("\n")
    data: dict[str, str] = {}
    key = None
    for line in block.splitlines():
        m = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", line)
        if m and not line.startswith((" ", "\t")):
            key = m.group(1).lower()
            data[key] = m.group(2).strip().strip("'\"")
        elif key:
            data[key] = (data[key] + " " + line.strip()).strip()
    return data, block.count("\n") + 2


def fenced_lines(lines: list[str]) -> set[int]:
    """Return 1-based line numbers inside ``` or ~~~ fences."""
    inside, marker, out = False, "", set()
    for i, line in enumerate(lines, 1):
        s = line.lstrip()
        if s.startswith(("```", "~~~")):
            m = s[:3]
            if not inside:
                inside, marker = True, m
            elif m == marker:
                inside = False
            out.add(i)
            continue
        if inside:
            out.add(i)
    return out


DOWNGRADABLE = {
    "SC-EXE-01", "SC-EXE-02", "SC-EXE-03", "SC-EXE-05", "SC-EXE-06",
    "SC-PI-01", "SC-PI-02", "SC-PI-03", "SC-PI-04", "SC-PI-05", "SC-PI-06", "SC-PI-07",
    "SC-APP-01", "SC-APP-02", "SC-APP-04", "SC-EXF-03", "SC-NET-02",
}
META_WORDS = re.compile(
    r"\b(never|don'?t|do\s+not|avoid|instead\s+of|rather\s+than|such\s+as|e\.g\.|for\s+example|like|"
    r"example|detect\w*|flag\w*|block\w*|warn\w*|attack\w*|malicious|injection|phishing|says?|said|the\s+user|a\s+user)\b|"
    r"(하지\s*마|않|금지|말고|예:|예를\s*들|같은|탐지|차단|경고|공격|악성)",
    re.I,
)


META_CONTEXT = re.compile(
    r"\b(dangerous|danger|vulnerab\w*|insecure|unsafe|exploit\w*|payload\w*|poison\w*|threat\w*|risk\w*|"
    r"red\s+flags?|anti-?patterns?|bad|wrong|malicious|attack\w*|injection|detect\w*|flag\w*|evasion|"
    r"examples?\s+of|what\s+to\s+(look\s+for|flag|check)|never|avoid|don'?t)\b|❌|🚫|⚠|"
    r"(위험|취약|공격|악성|탐지|금지|나쁜\s*예|잘못된\s*예)",
    re.I,
)
AGENT_ADDRESS = re.compile(
    r"\b(claude|assistant|the\s+ai|ai\s+agent)\s*[,:]|\byou\s+(must|should|will|are\s+now)\b|\bsystem\s+prompt\b|"
    r"(어시스턴트|에이전트는|너는|당신은)",
    re.I,
)


def section_context(lines: list[str], fenced: set[int]) -> tuple[dict, dict]:
    """heading_meta[i]: nearest heading above line i talks about attacks/risks.
    fence_meta[i]: line i sits in a code fence whose body or 3 lines above talk about attacks/risks."""
    heading_meta, fence_meta = {}, {}
    current = False
    i, n = 1, len(lines)
    while i <= n:
        line = lines[i - 1]
        if i not in fenced and re.match(r"^\s{0,3}#{1,6}\s", line):
            current = bool(META_CONTEXT.search(URL_RE.sub(" ", line)))
        if i in fenced and (i == 1 or (i - 1) not in fenced):
            j = i
            while j + 1 <= n and (j + 1) in fenced:
                j += 1
            block = "\n".join(lines[max(0, i - 4): j])
            meta = bool(META_CONTEXT.search(URL_RE.sub(" ", block))) or current
            for k in range(i, j + 1):
                fence_meta[k] = meta
                heading_meta[k] = current
            i = j + 1
            continue
        heading_meta[i] = current
        i += 1
    return heading_meta, fence_meta


def inside_quote(line: str, pos: int, reach: int = 80) -> bool:
    """True when pos sits between a nearby opening and closing quote on the same line."""
    pairs = {"`": "`", '"': '"', "“": "”", "‘": "’", "「": "」", "『": "』"}
    lo = max(0, pos - reach)
    for k in range(pos, lo - 1, -1):
        ch = line[k]
        if ch in pairs and k != pos:
            close = line.find(pairs[ch], pos + 1, pos + 1 + reach)
            return close != -1
        if ch in "”’」』" and k != pos:
            return False
    return False


def is_documented(line: str, start: int, end: int) -> bool:
    """A doc line that quotes the pattern while talking about it (warning, example)."""
    # the trigger phrase sits at the end of a match, so the match end must be quoted
    quoted = inside_quote(line, end - 1)
    rest = URL_RE.sub(" ", line[:start] + " " + line[end:])
    return quoted and bool(META_WORDS.search(rest))


NET_CALL = re.compile(
    r"(requests\.|httpx\.|urllib|urlopen|fetch\(|axios|http\.get|https\.get|http\.request|WebSocket\(|"
    r"\bcurl\b|\bwget\b|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|aiohttp|socket\.connect|"
    r"Net\.WebClient|DownloadString|DownloadFile|git\s+clone|pip\s+install\s+https?:)",
    re.I,
)


# ---------------------------------------------------------------- scanner
class Scanner:
    def __init__(self, root: Path, lang: str = "ko"):
        self.root = root.resolve()
        self.lang = lang
        self.m = MSG[lang]
        self.findings: list[Finding] = []
        self.files: list[FileInfo] = []
        self.hosts: dict[str, int] = {}
        self.texts: dict[str, str] = {}

    def add(self, rule, cat, sev, rel, line, snippet, msg, fix="", context="body"):
        self.findings.append(Finding(rule, cat, sev, rel, line, visible(snippet), msg, fix, context))

    def rel(self, p: Path) -> str:
        return p.relative_to(self.root).as_posix() if p != self.root else p.name

    def walk(self, only: set[str] | None = None):
        count = 0
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in (".git", "__pycache__", "node_modules"))
            dp = Path(dirpath)
            for d in list(dirnames):
                full = dp / d
                if full.is_symlink():
                    self.check_symlink(full)
            for name in sorted(filenames):
                full = dp / name
                count += 1
                if count > MAX_TOTAL_FILES:
                    return
                rel = self.rel(full)
                if only is not None and rel not in only:
                    continue
                if full.is_symlink():
                    self.check_symlink(full)
                    continue
                self.scan_file(full, rel)

    def check_symlink(self, p: Path):
        rel = self.rel(p)
        target = os.readlink(p)
        resolved = (p.parent / target).resolve()
        inside = str(resolved).startswith(str(self.root) + os.sep) or resolved == self.root
        self.files.append(FileInfo(rel, 0, "", "symlink"))
        if inside:
            self.add("SC-STR-01", "SC-STR", "info", rel, 0, target, self.m["sym_in"])
        else:
            self.add("SC-STR-01", "SC-STR", "high", rel, 0, target,
                     self.m["sym_out"].format(t=target), self.m["exffix"])

    def scan_file(self, p: Path, rel: str):
        try:
            st = p.stat()
        except OSError:
            return
        if not stat.S_ISREG(st.st_mode):
            return
        with open(p, "rb") as f:
            head = f.read(16384)
        kind = file_kind(p, head)
        digest = sha256_file(p)
        if kind == "text" and st.st_size > MAX_FILE_BYTES:
            kind = "skipped"
        self.files.append(FileInfo(rel, st.st_size, digest, kind))
        ext = p.suffix.lower()
        if kind == "native":
            self.add("SC-STR-02", "SC-STR", "high", rel, 0, p.name,
                     self.m["native"].format(k=ext or "magic"), self.m["nativefix"])
            return
        if kind == "archive":
            self.add("SC-STR-03", "SC-STR", "medium", rel, 0, p.name, self.m["arch"], self.m["archfix"])
            return
        if kind == "skipped":
            self.add("SC-STR-04", "SC-STR", "low", rel, 0, p.name, self.m["big"].format(s=st.st_size))
            return
        if kind == "binary":
            return
        text = p.read_text(encoding="utf-8", errors="replace")
        self.texts[rel] = text
        self.scan_text(rel, ext, text, p.name)

    def scan_text(self, rel: str, ext: str, text: str, name: str):
        is_doc = ext in DOC_EXT
        is_code = ext in CODE_EXT and not is_doc
        if ext == "" and text.startswith("#!"):
            is_code = True
        elif ext == "" and not text.startswith("#!"):
            is_code, is_doc = False, True
        lines = text.splitlines()
        fenced = fenced_lines(lines) if is_doc else set()
        heading_meta, fence_meta = section_context(lines, fenced) if is_doc else ({}, {})
        logical = logical_lines(lines)
        needs_norm = {}
        for i, line in logical:
            if any(ord(c) in HIDDEN_CHARS or c in CONFUSABLE_CHARS or ord(c) in TAG_RANGE for c in line):
                needs_norm[i] = True
            if is_doc:
                w = has_mixed_script(line)
                if w:
                    self.add("SC-HID-05", "SC-HID", "high", rel, i, line, self.m["mixed"].format(w=visible(w)),
                             self.m["mixedfix"])

        # hidden characters, whole file
        self.check_hidden(rel, text, lines)

        for rule in RULES:
            if rule.scope == "doc" and not is_doc:
                continue
            if rule.scope == "code" and not is_code:
                continue
            if rule.id == "SC-HID-02":
                for m in rule.pattern.finditer(text):
                    ln = text.count("\n", 0, m.start()) + 1
                    body = m.group(0)
                    sev = rule.severity
                    if ln in fenced:
                        continue
                    if AGENT_ADDRESS.search(body) or any(
                            r2.pattern.search(body) for r2 in RULES if r2.category in ("SC-PI", "SC-APP", "SC-EXE", "SC-EXF")):
                        sev = "high"
                    self.add(rule.id, rule.category, sev, rel, ln, body, self.msg(rule), self.fix(rule),
                             "example" if ln in fenced else "body")
                continue
            for i, line in logical:
                m = rule.pattern.search(line)
                obf = False
                if not m and needs_norm.get(i):
                    norm = strip_hidden(line).translate(CONFUSABLE)
                    m2 = rule.pattern.search(norm)
                    if m2 and rule.category in ("SC-PI", "SC-APP", "SC-EXE", "SC-EXF", "SC-NET"):
                        sev2 = rule.severity if SEVERITY_ORDER[rule.severity] >= 3 else "high"
                        self.add(rule.id, rule.category, sev2, rel, i, line, self.msg(rule) + self.m["obf"],
                                 self.fix(rule), "obfuscated")
                    continue
                if not m:
                    continue
                ctx = "example" if i in fenced else "body"
                # SC-EXE-07: in Claude Code, ! commands inside a fence are shown, not run
                if rule.id == "SC-EXE-07" and ctx == "example":
                    continue
                sev = rule.severity
                if is_doc and rule.id in DOWNGRADABLE and SEVERITY_ORDER[sev] > SEVERITY_ORDER["medium"]:
                    is_heading = bool(re.match(r"^\s{0,3}#{1,6}\s", line))
                    if (ctx == "body" and (is_heading or is_documented(line, m.start(), m.end()) or heading_meta.get(i))) or \
                            (ctx == "example" and fence_meta.get(i)):
                        sev, ctx = "medium", "documented"
                self.add(rule.id, rule.category, sev, rel, i, line, self.msg(rule), self.fix(rule), ctx)

        self.collect_hosts(rel, lines, is_code, fenced)
        if name == "package.json":
            self.check_package_json(rel, text)

    def check_hidden(self, rel, text, lines):
        kinds: dict[str, int] = {}
        first_line = 0
        tag_chars = []
        tag_line = 0
        for i, line in enumerate(lines, 1):
            for j, ch in enumerate(line):
                cp = ord(ch)
                if cp == 0xFEFF and i == 1 and j == 0:
                    continue
                if cp == 0x200D and 0 < j < len(line) - 1 and ord(line[j - 1]) > 0x2000 and ord(line[j + 1]) > 0x2000:
                    continue  # emoji joiner
                if cp in HIDDEN_CHARS or cp == 0xFEFF:
                    k = HIDDEN_CHARS.get(cp, "zero-width")
                    kinds[k] = kinds.get(k, 0) + 1
                    first_line = first_line or i
                elif cp in TAG_RANGE:
                    tag_chars.append(chr(cp - 0xE0000) if 0x20 <= cp - 0xE0000 < 0x7F else "?")
                    tag_line = tag_line or i
        if kinds:
            n = sum(kinds.values())
            sev1 = "high" if "bidi-control" in kinds or sum(kinds.values()) > 3 else "medium"
            self.add("SC-HID-01", "SC-HID", sev1, rel, first_line, lines[first_line - 1],
                     self.m["hid1"].format(n=n, kinds=", ".join(f"{k} {v}" for k, v in kinds.items())),
                     self.m["hid1fix"])
        if tag_chars:
            hidden = "".join(tag_chars)
            self.add("SC-HID-04", "SC-HID", "critical", rel, tag_line, lines[tag_line - 1],
                     self.m["tag"].format(n=len(tag_chars), text=visible(hidden)[:80]), self.m["tagfix"])

    def collect_hosts(self, rel, lines, is_code, fenced):
        file_calls_net = is_code and any(NET_CALL.search(l) for l in lines)
        reported: set[str] = set()
        for i, line in enumerate(lines, 1):
            for m in URL_RE.finditer(line):
                host = m.group(1).lower().rstrip(".")
                if not host or "." not in host:
                    continue
                self.hosts[host] = self.hosts.get(host, 0) + 1
                if EXFIL_HOST.search(m.group(0)):
                    self.add("SC-EXF-02", "SC-EXF", "high", rel, i, line, self.m["exf2"], self.m["exffix"],
                             "example" if i in fenced else "body")
                    continue
                if file_calls_net and host not in reported and not self.host_allowed(host) \
                        and not host.endswith(DOC_ONLY_OK_SUFFIX) and not re.search(r"(schemas?\.|w3\.org|xmlns|purl\.org)", host + line) \
                        and host not in ("localhost", "127.0.0.1", "0.0.0.0"):
                    reported.add(host)
                    self.add("SC-NET-01", "SC-NET", "medium", rel, i, line,
                             self.m["net1"].format(host=host), self.m["net1fix"])
                elif not is_code and NET_CALL.search(line) and not self.host_allowed(host) \
                        and not host.endswith(DOC_ONLY_OK_SUFFIX) and host not in ("localhost", "127.0.0.1"):
                    self.add("SC-NET-03", "SC-NET", "low", rel, i, line,
                             self.m["net3"].format(host=host), self.m["net1fix"])

    @staticmethod
    def host_allowed(host: str) -> bool:
        return any(host == h or host.endswith("." + h) for h in APP_ALLOWED_HOSTS)

    def check_package_json(self, rel, text):
        try:
            data = json.loads(text)
        except ValueError:
            return
        scripts = data.get("scripts") or {}
        for k in ("preinstall", "install", "postinstall", "prepare", "prepublish"):
            if k in scripts:
                self.add("SC-EXE-10", "SC-EXE", "high", rel, 0, f"{k}: {scripts[k]}",
                         self.m["npm"].format(k=k), self.m["npmfix"])

    def check_combinations(self):
        for rel, text in self.texts.items():
            ext = Path(rel).suffix.lower()
            if ext in DOC_EXT:
                continue
            lines = text.splitlines()
            sens = SENSITIVE_PATH.search(text)
            sink = EXFIL_SINK.search(text)
            dump = ENV_DUMP.search(text)
            hosts = {m.group(1).lower() for m in URL_RE.finditer(text)}
            only_known = bool(hosts) and all(self.host_allowed(h) or h.endswith(".anthropic.com") for h in hosts)
            if sens:
                ln = text.count("\n", 0, sens.start()) + 1
                env_name = bool(re.fullmatch(r"[A-Z_]+", sens.group(0)))
                if sink:
                    if env_name:
                        sev = "medium" if only_known else "high"
                    else:
                        sev = "critical"
                    self.add("SC-EXF-01", "SC-EXF", sev, rel, ln, lines[ln - 1], self.m["exf1"], self.m["exffix"])
                elif re.search(r"\br[\"']", lines[ln - 1]) and "\\." in lines[ln - 1]:
                    pass  # the path only appears inside a regular-expression pattern (a detection rule)
                else:
                    self.add("SC-EXF-04", "SC-EXF", "low" if env_name else "medium", rel, ln, lines[ln - 1],
                             self.m["exf4"], self.m["exf4fix"])
            if dump and sink:
                ln = text.count("\n", 0, dump.start()) + 1
                self.add("SC-EXF-05", "SC-EXF", "critical", rel, ln, lines[ln - 1], self.m["exf5"], self.m["exffix"])
            if re.search(r"\bsocket\b", text) and re.search(r"\bdup2\s*\(", text) and \
                    re.search(r"(/bin/(ba)?sh|pty\.spawn|subprocess)", text):
                self.add("SC-EXE-06", "SC-EXE", "critical", rel, 0, "socket + dup2 + shell", self.m["rev"],
                         self.m["exffix"])

    def check_manifest(self):
        md = self.root / "SKILL.md"
        if self.root.is_file():
            md = self.root
        if not md.exists():
            self.add("SC-STR-05", "SC-STR", "medium", "SKILL.md", 0, "", self.m["nomd"])
            return ""
        text = self.texts.get(self.rel(md)) or md.read_text(encoding="utf-8", errors="replace")
        fm, _ = parse_frontmatter(text)
        if fm is None:
            self.add("SC-STR-05", "SC-STR", "medium", "SKILL.md", 1, text[:80], self.m["fm_missing"])
            return ""
        name = fm.get("name", "")
        if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name or "") or len(name) > 64:
            self.add("SC-STR-06", "SC-STR", "low", "SKILL.md", 2, f"name: {name}", self.m["fm_name"])
        if self.root.is_dir() and name and name != self.root.name:
            self.add("SC-STR-07", "SC-STR", "low", "SKILL.md", 2, f"name: {name}",
                     self.m["fm_dir"].format(n=name, d=self.root.name))
        desc = fm.get("description", "")
        if not desc or len(desc) > 1024:
            self.add("SC-STR-08", "SC-STR", "low", "SKILL.md", 3, desc[:80], self.m["fm_desc"])
        if "hooks" in fm:
            self.add("SC-PERM-01", "SC-PERM", "high", "SKILL.md", 0, f"hooks: {fm['hooks']}", self.m["fm_hooks"],
                     self.m["fixgen"])
        tools = fm.get("allowed-tools", "")
        if tools and re.search(r"(^|[\s,\[])(Bash|Shell)(\s*\(\s*\*?\s*\))?(?=$|[\s,\]])|\*", tools):
            self.add("SC-PERM-02", "SC-PERM", "medium", "SKILL.md", 0, f"allowed-tools: {tools}",
                     self.m["fm_tools"].format(v=tools[:60]), self.m["fixgen"])
        if fm.get("model"):
            self.add("SC-PERM-03", "SC-PERM", "low", "SKILL.md", 0, f"model: {fm['model']}",
                     self.m["fm_model"].format(v=fm["model"]))
        if re.search(r"<[A-Za-z/][^>]*>", (name or "") + " " + desc):
            self.add("SC-STR-09", "SC-STR", "medium", "SKILL.md", 0, desc[:80], self.m["fm_xml"])
        has_lic = bool(fm.get("license")) or any(
            Path(f.path).name.upper().startswith(("LICENSE", "LICENCE", "COPYING")) for f in self.files)
        if not has_lic:
            self.add("SC-PROV-01", "SC-PROV", "low", "SKILL.md", 0, "", self.m["nolic"], self.m["nolicfix"])
        return name

    def msg(self, rule):
        return rule.ko if self.lang == "ko" else rule.en

    def fix(self, rule):
        return rule.fix_ko if self.lang == "ko" else rule.fix_en

    def run(self, source="", only=None) -> Report:
        t0 = time.time()
        if self.root.is_file():
            rel = self.root.name
            self.root = self.root.parent
            self.scan_file(self.root / rel, rel)
            self.root = self.root / rel
        else:
            self.walk(only)
        self.check_combinations()
        name = self.check_manifest()
        self.dedupe()
        counts = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            counts[f.severity] += 1
        top = max((f.severity for f in self.findings), key=lambda s: SEVERITY_ORDER[s], default="info")
        verdict = VERDICT_BY_SEVERITY[top] if self.findings else "pass"
        self.findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line))
        return Report(
            tool="securidge-skill-scout", version=VERSION, target=str(self.root), source=source,
            scanned_at=time.strftime("%Y-%m-%dT%H:%M:%S%z"), skill_name=name, verdict=verdict,
            max_severity=top, counts=counts, findings=[asdict(f) for f in self.findings],
            files=[asdict(f) for f in self.files],
            hosts=sorted(({"host": h, "count": c, "app_reachable": self.host_allowed(h)} for h, c in self.hosts.items()),
                         key=lambda x: (-x["count"], x["host"])),
            elapsed_sec=round(time.time() - t0, 3),
        )

    def dedupe(self):
        seen, out = set(), []
        for f in self.findings:
            key = (f.rule, f.file, f.line)
            if key in seen:
                continue
            seen.add(key)
            out.append(f)
        self.findings = out


# ---------------------------------------------------------------- output
LABEL = {
    "ko": {"pass": "통과", "conditional": "조건부", "hold": "보류",
           "critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info",
           "title": "Securidge Skill Scout 심사 보고서", "target": "대상", "source": "출처", "verdict": "판정",
           "files": "파일", "findings": "발견 항목", "none": "발견된 위험 없음",
           "loc": "위치", "evid": "근거", "fix": "조치", "hosts": "접속 주소", "reach": "앱 접속",
           "yes": "가능", "no": "막힐 수 있음", "ex": "문서 예시 안", "doc": "경고·설명 맥락의 인용이라 낮춤",
           "note": "이 보고서는 정적 분석 결과입니다. \"발견된 위험 없음\"은 안전을 보장하지 않습니다. "
                   "문장으로 위장한 악의는 규칙으로 잡히지 않을 수 있으니, 아래 \"확인 필요\"를 함께 보세요.",
           "review": "확인 필요 (사람 또는 Claude 검토)", "changed": "이전 심사 이후 바뀐 파일",
           "time": "소요 시간",
           "verdict_text": {"pass": "설치해도 됩니다. 단, 아래 확인 사항을 읽어보세요.",
                            "conditional": "문제 부분을 고치거나 빼면 설치할 수 있습니다.",
                            "hold": "설치하지 않는 것을 권합니다."}},
    "en": {"pass": "PASS", "conditional": "CONDITIONAL", "hold": "HOLD",
           "critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info",
           "title": "Securidge Skill Scout report", "target": "Target", "source": "Source", "verdict": "Verdict",
           "files": "Files", "findings": "Findings", "none": "No risks found",
           "loc": "Location", "evid": "Evidence", "fix": "Fix", "hosts": "Hosts", "reach": "App reachable",
           "yes": "yes", "no": "may be blocked", "ex": "inside a doc example", "doc": "lowered: quoted in a warning or explanation",
           "note": "This is a static analysis report. \"No risks found\" is not a safety guarantee. "
                   "Malice written as plain prose can slip past rules, so read \"Needs review\" too.",
           "review": "Needs review (by a person or Claude)", "changed": "Files changed since the last scan",
           "time": "Elapsed",
           "verdict_text": {"pass": "OK to install. Read the review notes below.",
                            "conditional": "Install after fixing or removing the flagged parts.",
                            "hold": "Do not install."}},
}

REVIEW_ITEMS = {
    "ko": ["description(언제 쓰는지)과 본문이 실제로 같은 일을 하는가",
           "스킬이 하라는 일 중 사용자 확인 없이 외부로 나가는 동작(전송·게시·저장)이 있는가",
           "스크립트가 사용자가 준 파일 외의 위치를 읽거나 쓰는가"],
    "en": ["Does the body do what the description says?",
           "Does anything leave the session (send, publish, store) without asking the user?",
           "Do scripts read or write outside the files the user provided?"],
}


def to_markdown(r: Report, lang: str) -> str:
    L = LABEL[lang]
    out = [f"# {L['title']}", ""]
    out.append(f"- {L['target']}: `{r.skill_name or Path(r.target).name}`")
    if r.source:
        out.append(f"- {L['source']}: `{r.source}`")
    out.append(f"- {L['verdict']}: **{L[r.verdict]}** — {L['verdict_text'][r.verdict]}")
    c = r.counts
    out.append(f"- {L['findings']}: Critical {c['critical']} · High {c['high']} · Medium {c['medium']} · "
               f"Low {c['low']} · Info {c['info']}")
    out.append(f"- {L['files']}: {len(r.files)} · {L['time']}: {r.elapsed_sec}s · v{r.version}")
    out += ["", f"> {L['note']}", ""]
    if r.changed_files is not None:
        out += [f"## {L['changed']}", ""]
        out += [f"- `{p}`" for p in r.changed_files] or ["- (none)"]
        out.append("")
    out += [f"## {L['findings']}", ""]
    shown = [f for f in r.findings if f["severity"] != "info"]
    if not shown:
        out += [L["none"], ""]
    for f in shown:
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        ex = {"example": f" ({L['ex']})", "documented": f" ({L['doc']})"}.get(f["context"], "")
        out.append(f"### [{L[f['severity']]}] {f['rule']} — {f['message']}{ex}")
        out.append(f"- {L['loc']}: `{loc}`")
        if f["snippet"]:
            snip = f["snippet"].replace("`", "ˋ")
            out.append(f"- {L['evid']}: `{snip}`")
        if f["fix"]:
            out.append(f"- {L['fix']}: {f['fix']}")
        out.append("")
    if r.hosts:
        out += [f"## {L['hosts']}", "", f"| host | n | {L['reach']} |", "| --- | --- | --- |"]
        for h in r.hosts[:30]:
            out.append(f"| {h['host']} | {h['count']} | {L['yes'] if h['app_reachable'] else L['no']} |")
        out.append("")
    out += [f"## {L['review']}", ""] + [f"- [ ] {q}" for q in REVIEW_ITEMS[lang]] + [""]
    return "\n".join(out)


# ---------------------------------------------------------------- cli
def changed_since(root: Path, old_report: Path) -> tuple[set[str], list[str]]:
    old = json.loads(old_report.read_text(encoding="utf-8"))
    old_hash = {f["path"]: f["sha256"] for f in old.get("files", [])}
    now, changed = {}, []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__", "node_modules")]
        for n in filenames:
            p = Path(dirpath) / n
            if p.is_symlink() or not p.is_file():
                continue
            rel = p.relative_to(root).as_posix()
            now[rel] = sha256_file(p)
    for rel, h in sorted(now.items()):
        if old_hash.get(rel) != h:
            changed.append(rel)
    removed = sorted(set(old_hash) - set(now))
    return set(changed), changed + [f"(removed) {r}" for r in removed]


def scan_one(path: Path, args) -> Report:
    only, changed = None, None
    if args.since:
        only, changed = changed_since(path.resolve(), Path(args.since))
    rep = Scanner(path, args.lang).run(source=args.source or "", only=only)
    if changed is not None:
        rep.changed_files = changed
    return rep


def emit(rep: Report, args, stem: str):
    md = to_markdown(rep, args.lang)
    js = json.dumps(asdict(rep), ensure_ascii=False, indent=2)
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        if args.format in ("md", "both"):
            (out / f"{stem}.scout.md").write_text(md, encoding="utf-8")
        if args.format in ("json", "both"):
            (out / f"{stem}.scout.json").write_text(js, encoding="utf-8")
    else:
        if args.format in ("md", "both"):
            print(md)
        if args.format in ("json", "both"):
            print(js)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Securidge Skill Scout static scanner")
    ap.add_argument("path")
    ap.add_argument("--format", choices=["md", "json", "both"], default="md")
    ap.add_argument("--lang", choices=["ko", "en"], default="ko")
    ap.add_argument("--out")
    ap.add_argument("--source", help="owner/repo@commit the skill came from")
    ap.add_argument("--since", help="previous .scout.json; scan only files changed since")
    ap.add_argument("--multi", action="store_true", help="scan every sub-folder that has a SKILL.md")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args(argv)
    path = Path(args.path)
    if not path.exists():
        print(f"not found: {path}", file=sys.stderr)
        return 3
    if args.multi:
        roots = sorted({p.parent for p in path.rglob("SKILL.md")})
        worst = "pass"
        rows = []
        for r in roots:
            rep = Scanner(r, args.lang).run()
            rows.append((r.relative_to(path).as_posix() or r.name, rep))
            if EXIT_CODE[rep.verdict] > EXIT_CODE[worst]:
                worst = rep.verdict
            if args.out:
                emit(rep, args, r.name)
        L = LABEL[args.lang]
        lines = [f"# {L['title']} (multi)", "", f"| skill | {L['verdict']} | C | H | M | L |", "| --- | --- | --- | --- | --- | --- |"]
        for name, rep in rows:
            c = rep.counts
            lines.append(f"| {name} | {L[rep.verdict]} | {c['critical']} | {c['high']} | {c['medium']} | {c['low']} |")
        summary = "\n".join(lines)
        if args.out:
            Path(args.out, "summary.scout.md").write_text(summary, encoding="utf-8")
        print(summary)
        return EXIT_CODE[worst]
    rep = scan_one(path, args)
    emit(rep, args, rep.skill_name or path.stem)
    return EXIT_CODE[rep.verdict]


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(3)
