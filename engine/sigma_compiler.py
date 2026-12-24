import os
import re
import yaml

SIGMA_FIELD_ALLOWLIST = {
    "message": "message",
    "CommandLine": "message",
    "cmd": "message",
    "url": "message",
    "c-uri-query": "message",
    "query": "message",
    "src_ip": "source_ip",
    "SourceIp": "source_ip",
    "source_ip": "source_ip",
    "dst_ip": "destination_ip",
    "DestinationIp": "destination_ip",
    "destination_ip": "destination_ip",
    "user": "username",
    "User": "username",
    "username": "username",
    "hostname": "hostname",
    "Computer": "hostname",
    "event_type": "event_type",
    "action": "action",
    "severity": "severity",
    "port": "port",
    "DestinationPort": "port",
    "dport": "port",
}

MITRE_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


def sqlite_regexp(pattern: str, value) -> int:
    if value is None:
        return 0
    try:
        return 1 if re.search(str(pattern), str(value), re.IGNORECASE) else 0
    except re.error:
        return 0


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def extract_mitre_from_tags(tags: list) -> tuple[str, str]:
    tactic = "Sigma Analytics"
    technique = "T1059"
    for tag in tags or []:
        t = str(tag).strip()
        m = MITRE_TAG_RE.match(t)
        if m:
            technique = m.group(1).upper()
        elif t.lower().startswith("attack."):
            tactic = t.split(".", 1)[1].replace("_", " ").title()
    return tactic, technique


def _resolve_event_field(event: dict, sigma_field: str):
    mapped = SIGMA_FIELD_ALLOWLIST.get(sigma_field, sigma_field)
    if mapped in event and event[mapped] is not None:
        return event[mapped]
    if sigma_field in event and event[sigma_field] is not None:
        return event[sigma_field]
    details = event.get("details")
    if isinstance(details, dict):
        if sigma_field in details:
            return details[sigma_field]
        if sigma_field in ("CommandLine", "cmd") and details.get("command") is not None:
            return details["command"]
        if sigma_field in ("url", "c-uri-query") and details.get("url") is not None:
            return details["url"]
    return event.get("message") if mapped == "message" else None


def _match_value(actual, expected, modifiers: list[str]) -> bool:
    if actual is None:
        return False
    a_str = str(actual)
    e_str = str(expected)

    if "re" in modifiers:
        try:
            return bool(re.search(e_str, a_str, re.IGNORECASE))
        except re.error:
            return False
    if "contains" in modifiers:
        return e_str.lower() in a_str.lower()
    if "startswith" in modifiers:
        return a_str.lower().startswith(e_str.lower())
    if "endswith" in modifiers:
        return a_str.lower().endswith(e_str.lower())
    return a_str.lower() == e_str.lower()


def _match_selection_block(selection, event: dict) -> bool:
    if isinstance(selection, list):
        return any(_match_selection_block(item, event) for item in selection)
    if not isinstance(selection, dict):
        return False

    for raw_key, expected in selection.items():
        parts = str(raw_key).split("|")
        field = parts[0]
        modifiers = [m.lower() for m in parts[1:]]
        actual = _resolve_event_field(event, field)

        if isinstance(expected, list):
            if "all" in modifiers:
                if not all(_match_value(actual, v, modifiers) for v in expected):
                    return False
            else:
                if not any(_match_value(actual, v, modifiers) for v in expected):
                    return False
        else:
            if not _match_value(actual, expected, modifiers):
                return False
    return True


def _sql_for_field_expr(raw_key: str, expected) -> tuple[str, list]:
    parts = str(raw_key).split("|")
    field = parts[0]
    modifiers = [m.lower() for m in parts[1:]]
    sql_col = SIGMA_FIELD_ALLOWLIST.get(field)
    if not sql_col:
        sql_col = "message"

    def single_clause(val) -> tuple[str, list]:
        s = str(val)
        escaped = _escape_like(s)
        if "re" in modifiers:
            return f"COALESCE(CAST({sql_col} AS TEXT), '') REGEXP ?", [s]
        if "contains" in modifiers:
            return f"LOWER(COALESCE(CAST({sql_col} AS TEXT), '')) LIKE LOWER(?) ESCAPE '\\'", [f"%{escaped}%"]
        if "startswith" in modifiers:
            return f"LOWER(COALESCE(CAST({sql_col} AS TEXT), '')) LIKE LOWER(?) ESCAPE '\\'", [f"{escaped}%"]
        if "endswith" in modifiers:
            return f"LOWER(COALESCE(CAST({sql_col} AS TEXT), '')) LIKE LOWER(?) ESCAPE '\\'", [f"%{escaped}"]
        if sql_col == "port":
            s_val = s.strip()
            port_val = int(s_val) if s_val.isascii() and s_val.isdigit() else -1
            return "port = ?", [port_val]
        return f"LOWER(COALESCE(CAST({sql_col} AS TEXT), '')) = LOWER(?)", [s]

    if isinstance(expected, list):
        sub_sqls = []
        params = []
        for item in expected:
            cl, pr = single_clause(item)
            sub_sqls.append(cl)
            params.extend(pr)
        joiner = " AND " if "all" in modifiers else " OR "
        return "(" + joiner.join(sub_sqls) + ")", params

    return single_clause(expected)


def _sql_for_selection(selection) -> tuple[str, list]:
    if isinstance(selection, list):
        or_clauses = []
        params = []
        for item in selection:
            cl, pr = _sql_for_selection(item)
            or_clauses.append(cl)
            params.extend(pr)
        return "(" + " OR ".join(or_clauses) + ")", params

    if not isinstance(selection, dict) or not selection:
        return "1=0", []

    and_clauses = []
    params = []
    for key, val in selection.items():
        cl, pr = _sql_for_field_expr(key, val)
        and_clauses.append(cl)
        params.extend(pr)
    return "(" + " AND ".join(and_clauses) + ")", params


def _tokenize_condition(cond_str: str) -> list[str]:
    # Expand Sigma `1 of pattern*` / `all of pattern*` placeholders before tokenizing
    raw_tokens = re.findall(r"\(|\)|\b1\s+of\s+[^\s()]+|\ball\s+of\s+[^\s()]+|\band\b|\bor\b|\bnot\b|[^\s()]+", cond_str, re.IGNORECASE)
    return raw_tokens


def _parse_and_compile_ast(cond_str: str, detection: dict):
    sel_names = [k for k in detection.keys() if k != "condition"]
    tokens = _tokenize_condition(cond_str)
    pos = [0]

    def peek():
        return tokens[pos[0]] if pos[0] < len(tokens) else None

    def consume():
        tok = tokens[pos[0]]
        pos[0] += 1
        return tok

    def match_wildcard(pattern: str) -> list[str]:
        if pattern.lower() == "them":
            return [k for k in sel_names if not k.lower().startswith("filter")]
        regex = "^" + re.escape(pattern).replace("\\*", ".*") + "$"
        return [k for k in sel_names if re.match(regex, k, re.IGNORECASE)]

    def parse_expr():
        node = parse_term()
        while peek() and peek().lower() == "or":
            consume()
            right = parse_term()
            node = ("OR", node, right)
        return node

    def parse_term():
        node = parse_factor()
        while peek() and peek().lower() == "and":
            consume()
            right = parse_factor()
            node = ("AND", node, right)
        return node

    def parse_factor():
        tok = peek()
        if not tok:
            return ("CONST", False)
        if tok.lower() == "not":
            consume()
            return ("NOT", parse_factor())
        if tok == "(":
            consume()
            inner = parse_expr()
            if peek() == ")":
                consume()
            return inner
        consume()
        m_one = re.match(r"^(1|all)\s+of\s+(.+)$", tok, re.IGNORECASE)
        if m_one:
            quant = m_one.group(1).lower()
            targets = match_wildcard(m_one.group(2))
            if not targets:
                return ("CONST", False)
            op = "OR" if quant == "1" else "AND"
            cur = ("SEL", targets[0])
            for t in targets[1:]:
                cur = (op, cur, ("SEL", t))
            return cur
        return ("SEL", tok)

    ast = parse_expr()

    def eval_ast(node, event: dict) -> bool:
        kind = node[0]
        if kind == "CONST":
            return bool(node[1])
        if kind == "SEL":
            sel = detection.get(node[1])
            return _match_selection_block(sel, event) if sel is not None else False
        if kind == "NOT":
            return not eval_ast(node[1], event)
        if kind == "AND":
            return eval_ast(node[1], event) and eval_ast(node[2], event)
        if kind == "OR":
            return eval_ast(node[1], event) or eval_ast(node[2], event)
        return False

    def to_sql(node) -> tuple[str, list]:
        kind = node[0]
        if kind == "CONST":
            return ("1=1" if node[1] else "1=0"), []
        if kind == "SEL":
            sel = detection.get(node[1])
            return _sql_for_selection(sel) if sel is not None else ("1=0", [])
        if kind == "NOT":
            cl, pr = to_sql(node[1])
            return f"(NOT {cl})", pr
        if kind in ("AND", "OR"):
            c1, p1 = to_sql(node[1])
            c2, p2 = to_sql(node[2])
            return f"({c1} {kind} {c2})", p1 + p2
        return "1=0", []

    sql_where, sql_params = to_sql(ast)
    return eval_ast, ast, sql_where, sql_params


def compile_sigma_rule(source) -> dict:
    """
    Compile a Sigma YAML dict or raw YAML string into:
      - metadata (id, title, level, mitre tactic & technique)
      - Python AST matcher callable `match(event) -> bool`
      - Parameterized SQLite WHERE clause (`sql_where`, `sql_params`)
    """
    rule = yaml.safe_load(source) if isinstance(source, str) else source
    if not isinstance(rule, dict) or not isinstance(rule.get("detection"), dict):
        raise ValueError("Invalid Sigma YAML: missing 'detection' section")

    detection = rule["detection"]
    cond_str = str(detection.get("condition") or "").strip()
    if not cond_str:
        raise ValueError("Invalid Sigma YAML: missing 'detection.condition'")

    eval_ast, ast, sql_where, sql_params = _parse_and_compile_ast(cond_str, detection)
    tactic, technique = extract_mitre_from_tags(rule.get("tags", []))
    level = str(rule.get("level", "medium")).upper()
    if level == "INFORMATIONAL":
        level = "LOW"

    return {
        "id": str(rule.get("id") or rule.get("title", "sigma-rule")).upper(),
        "title": str(rule.get("title") or "Untitled Sigma Rule"),
        "description": str(rule.get("description") or ""),
        "severity": level if level in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "MEDIUM",
        "mitre": {"tactic": tactic, "technique": technique},
        "logsource": rule.get("logsource", {}),
        "condition": cond_str,
        "sql_where": sql_where,
        "sql_params": sql_params,
        "matcher": lambda ev: eval_ast(ast, ev),
    }


def load_sigma_directory(sigma_dir: str) -> list[dict]:
    compiled = []
    if not sigma_dir or not os.path.exists(sigma_dir):
        return compiled
    for fname in sorted(os.listdir(sigma_dir)):
        if fname.endswith(".yml") or fname.endswith(".yaml"):
            path = os.path.join(sigma_dir, fname)
            with open(path, "r", encoding="utf-8") as f:
                raw_yaml = f.read()
            try:
                item = compile_sigma_rule(raw_yaml)
                item["filename"] = fname
                item["raw_yaml"] = raw_yaml
                compiled.append(item)
            except Exception as exc:
                print(f"Skipping Sigma rule {fname}: {exc}")
    return compiled
