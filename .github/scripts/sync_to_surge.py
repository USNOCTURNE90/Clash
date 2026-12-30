import ipaddress
import re
from sync_guard import sync

RULE_PREFIXES = (
    'DOMAIN,',
    'DOMAIN-SUFFIX,',
    'DOMAIN-KEYWORD,',
    'IP-CIDR,',
    'IP-CIDR6,',
    'IP-ASN,',
    'PROCESS-NAME,',
    'AND,',
)

def udp_port_rule(line, *, clash):
    match = re.fullmatch(r'AND,\(\((?:PROTOCOL|NETWORK),UDP\),\(DE?ST-PORT,(\d+-\d+)\)\)', line, re.I)
    if not match:
        return line
    proto, port = ('NETWORK', 'DST-PORT') if clash else ('PROTOCOL', 'DEST-PORT')
    return f'AND,(({proto},UDP),({port},{match.group(1)}))'


def normalize(line: str):
    line = line.strip()
    if not line:
        return None
    if line.startswith('#'):
        return None
    if line in {'rules:', 'payload:'}:
        return None
    if line.startswith('- '):
        line = line[2:].strip()
    if line.startswith('#') or re.match(r'^(?:PROCESS-NAME|DOMAIN-SUFFIX),\s*#', line):
        return None
    if ' #' in line:
        line = line.split(' #', 1)[0].strip()
    if not line:
        return None
    if line.startswith(RULE_PREFIXES):
        return line

    # Windows 可执行文件名也含有点号，先于域名判断。
    if line.lower().endswith('.exe'):
        return f'PROCESS-NAME,{line}'

    m = re.fullmatch(r'([^,/]+)(?:/(\d{1,2}))?(?:,(no-resolve))?', line, re.IGNORECASE)
    if m:
        raw_ip = m.group(1)
        mask = m.group(2)
        extra = f",{m.group(3)}" if m.group(3) else ''
        try:
            ipaddress.IPv4Address(raw_ip)
            return f'IP-CIDR,{raw_ip}/{mask or "32"}{extra}'
        except ValueError:
            pass

    if '.' in line:
        return f'DOMAIN-SUFFIX,{line}'

    return f'PROCESS-NAME,{line}'


if __name__ == '__main__':
    sync('Clash', normalize, udp_port_rule)
