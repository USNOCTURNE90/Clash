"""Incremental sync between the two rule repositories. Run from the repo root."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone

STATE = Path('.github/sync_state/pending_deletions.json')
HEADER = ('# 最后更新时间:', '# 从Surge自动', '# 从Clash自动', '# 原始文件:')
MARK = '# ⏳ 此文件已在 Surge 中删除，将于'
AUTO = '[AUTO_SYNC]'
TZ = timezone(timedelta(hours=8))


def git(*args, cwd='.'):
    return subprocess.check_output(['git', *args], cwd=cwd, text=True).rstrip('\n')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def valid(name):
    path = Path(name)
    return (name and name == path.name and not name.startswith('.')
            and path.suffix not in {'.py', '.yml', '.yaml', '.json', '.md'})


def changes(target):
    # The last published source SHA covers every push in the quiet period.
    # An inbound sync becomes a new common baseline for the files it touched.
    start = git('log', '-1', '--diff-filter=A', '--format=%H', '--', '.github/scripts/sync_guard.py')
    last = git('log', '-1', '--grep=^Rules-Source: ', '--format=%B', cwd=target)
    if last:
        start = last.split('Rules-Source: ')[-1].strip()
    if not start or git('merge-base', start, 'HEAD') != start:
        raise RuntimeError('No shared checkpoint. Check branch history before syncing.')
    changed = {}
    for rev in git('rev-list', '--first-parent', '--reverse', start + '..HEAD').splitlines():
        title = git('show', '-s', '--format=%s', rev)
        paths = git('diff', '--no-renames', '--name-only', '-z', rev+'^', rev).split('\0')
        for name in filter(valid, paths):
            if title.startswith(AUTO):
                if '本地格式化' not in title:
                    changed.pop(name, None)
            else:
                changed.setdefault(name, rev+'^')
    return changed


def body(text):
    return [l for l in text.splitlines() if l.strip() and not l.startswith(HEADER)]


def write_rule(path, output, source, local, current):
    if path.exists() and body(path.read_text()) == output:
        return
    label = '标准化' if local else '同步'
    header = (f'# 最后更新时间: {current:%Y-%m-%d %H:%M:%S} (北京时间)\n'
              f'# 从{source}自动{label}\n# 原始文件: {path.name}\n')
    path.write_text(header + '\n'.join(output) + '\n')


def publish(path, message):
    git('add', '-A', cwd=path)
    if not git('diff', '--cached', '--name-only', cwd=path):
        return
    git('-c', 'user.name=github-actions[bot]', '-c',
        'user.email=41898282+github-actions[bot]@users.noreply.github.com',
        'commit', '-m', AUTO + ' ' + message, cwd=path)
    # Never force-push. A concurrent save must win.
    git('push', 'origin', 'HEAD', cwd=path)


def sync(source, normalize, udp_port_rule, deleting=False):
    dest = 'Clash' if source == 'Surge' else 'Surge'
    branch = os.environ['TARGET_BRANCH']
    url = f"https://x-access-token:{os.environ['GITHUB_TOKEN']}@github.com/{os.environ['TARGET_REPO']}.git"
    head = git('rev-parse', 'HEAD')
    pending = json.loads(STATE.read_text())
    if deleting and not pending:
        return
    now = datetime.now(TZ)

    def render(text, platform):
        clash = platform == 'Clash'
        lines = ['rules:'] if clash else []
        for raw in body(text):
            if raw.lstrip().startswith('#'):
                lines.append(raw)
                continue
            rule = normalize(raw)
            if rule:
                lines.append(('  - ' if clash else '') + udp_port_rule(rule, clash=clash))
        return lines

    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp)
        git('clone', '-q', '-b', branch, '--single-branch', url, tmp)
        changed = {} if deleting else changes(target)
        keep = []
        restored = set()
        for item in pending:
            name = item['filename']
            if not valid(name) or item['repo'] != source or item['target_repo'] != dest:
                raise ValueError('Invalid pending deletion')
            remote = target / name
            if remote.is_symlink() or Path(name).is_symlink():
                raise ValueError('Unexpected symlink')
            if Path(name).exists() and remote.exists() and digest(remote) == item.get('digest'):
                if deleting:
                    keep.append(item)  # Let the next sync clear the marker and publish the restored file.
                else:
                    restored.add(name)
                continue
            if not remote.exists() or digest(remote) != item.get('digest'):
                print('Cancelled deletion:', name)
                continue
            if deleting and now - datetime.fromisoformat(item['requested_at']) >= timedelta(minutes=5):
                remote.unlink()
            else:
                keep.append(item)

        for name, before in changed.items():
            local, remote = Path(name), target / name
            if local.is_symlink() or remote.is_symlink():
                raise ValueError('Unexpected symlink')
            old = git('show', before+':'+name) if git('ls-tree', before, '--', name) else None
            text = local.read_text() if local.exists() else None
            other = remote.read_text() if remote.exists() else None
            # Editing a marked Clash rule cancels the pending Surge deletion.
            if source == 'Clash' and old and old.startswith(MARK) and text is not None:
                if text.startswith(MARK):
                    text = text.partition('\n')[2]
                if other is None:
                    old = None
            expected = render(old, dest) if old is not None else None
            output = render(text, dest) if text is not None else None
            if text is not None:
                write_rule(local, render(text, source), source, True, now)
            if name in restored:
                write_rule(remote, output, source, False, now)
                continue
            if other is not None and body(other) == output:
                continue
            if output == expected and other is not None:
                continue
            if other is None and text is not None and old is not None:
                # Re-creating a file after its delayed deletion is a new addition.
                history = git('log', '-1', '--format=%s', '--', name, cwd=target)
                if history.startswith(AUTO + ' 处理延迟删除') and git(
                        'log', '-1', '--diff-filter=A', '--format=%H', before+'..HEAD', '--', name):
                    expected = None
                continue
            if any(i['filename'] == name for i in keep):
                continue
            if other is not None and other.startswith(MARK):
                other = other.partition('\n')[2]
            if (body(other) if other is not None else None) != expected:
                if other is None and output is None:
                    continue
                raise RuntimeError(f'{name}: both repositories changed. Preserving both versions.')
            if text is not None:
                write_rule(remote, output, source, False, now)
            elif other is not None:
                if source == 'Surge':
                    due = now + timedelta(minutes=5)
                    remote.write_text(f'{MARK} {due:%Y-%m-%d %H:%M:%S} (北京时间) 自动删除 — 删除本行取消删除\n'+other)
                keep.append(dict(repo=source, target_repo=dest, filename=name,
                                 requested_at=now.isoformat(), digest=digest(remote)))

        if keep != pending:
            STATE.write_text(json.dumps(keep, ensure_ascii=False, indent=2)+'\n')
        current = git('ls-remote', 'origin', 'refs/heads/'+git('branch', '--show-current')).split()[0]
        if current != head:
            raise RuntimeError('Branch advanced. Stale checkout will not be published.')
        if deleting:
            publish(target, '处理延迟删除')
            publish('.', '更新待删除状态')
            return
        publish('.', '本地格式化 '+source+' 规则集')
        trailer = '\n\nRules-Source: '+head
        publish(target, '从'+source+'自动同步规则集'+trailer)
