"""Offline checks for the subset shared by Surge and Clash."""
from difflib import SequenceMatcher
import ipaddress
import re


def validate(rule):
    kind, _, value = rule.partition(',')
    if not value.strip() or value != value.strip() or '#' in value or not value.isprintable():
        raise ValueError('empty or malformed rule')
    if kind == 'AND':
        match = re.fullmatch(r'\(\((?:PROTOCOL|NETWORK),UDP\),\((?:DEST|DST)-PORT,(\d+)-(\d+)\)\)', value)
        if not match or not 1 <= int(match[1]) <= int(match[2]) <= 65535:
            raise ValueError('unsupported logical rule or invalid UDP range')
    elif kind in ('IP-CIDR', 'IP-CIDR6', 'IP-ASN'):
        address, sep, flag = value.partition(',')
        if sep and flag != 'no-resolve':
            raise ValueError('invalid IP rule flag')
        if kind == 'IP-ASN':
            if not address.isdecimal() or not 0 < int(address) < 2**32:
                raise ValueError('invalid ASN')
        else:
            net = ipaddress.ip_network(address)
            if net.version != (6 if kind == 'IP-CIDR6' else 4):
                raise ValueError('IP version mismatch')
    elif ',' in value:
        raise ValueError('extra fields or unknown rule type')
    elif kind in ('DOMAIN', 'DOMAIN-SUFFIX'):
        if len(value) > 253 or any(not re.fullmatch(r'[\w-]{1,63}', part)
                                   for part in value.split('.')):
            raise ValueError('expected a hostname without path, scheme or port')
        if re.fullmatch(r'[0-9.]+', value) or value.lower().endswith('.exe'):
            raise ValueError('IP or executable used as a domain')
    elif kind not in ('PROCESS-NAME', 'DOMAIN-KEYWORD'):
        raise ValueError('unsupported rule type')


def merge(base, surge, clash):
    """Merge disjoint changes in base coordinates. Never guess between replacements."""
    edits = []
    for version in (surge, clash):
        for op, i, j, k, m in SequenceMatcher(None, base, version, autojunk=False).get_opcodes():
            if op == 'equal':
                continue
            replacement = version[k:m]
            for a, b, lines in edits:
                if (i, j, replacement) == (a, b, lines):
                    break
                if i == j == a == b and i == len(base) and not any(
                        line.lstrip().startswith('#') for line in lines + replacement):
                    # Appends to one policy list are independent. Keep Surge first.
                    lines.extend(line for line in replacement if line not in lines)
                    break
                if i == a or a < i < b or i < a < j:
                    raise ValueError('both repositories changed the same rules')
            else:
                edits.append((i, j, replacement))
    result = base.copy()
    for i, j, lines in sorted(edits, reverse=True):
        result[i:j] = lines
    return result
