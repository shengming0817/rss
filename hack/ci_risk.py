"""Read test-owned risk groups from Cargo targets and match archived test identities."""
from pathlib import Path, PurePosixPath
import re
import tomllib


def names(value, pattern):
    if not isinstance(value, list) or not all(isinstance(v, str) and re.fullmatch(pattern, v) for v in value):
        raise ValueError(f'invalid string list: {value!r}')
    return sorted(set(value))


def paths(value, prefix):
    result = []
    for item in names(value, r'[\w./-]+'):
        path = PurePosixPath(item)
        if path.is_absolute() or '..' in path.parts or not path.parts:
            raise ValueError(f'invalid input path {item}')
        result.append(str(prefix / path) + ('/' if item.endswith('/') else ''))
    return result


def declarations(root, metadata, *, require=True):
    members = {p['name']: p for p in metadata['packages'] if p['id'] in metadata['workspace_members']}
    groups = {}
    for package, member in members.items():
        for target in member['targets']:
            if target['kind'] != ['test']:
                continue
            source = Path(target['src_path']).resolve().relative_to(root)
            content = (root / source).read_text()
            if not content.startswith('/* rss-ci\n'):
                if require and (package.endswith('-integration') or '/* rss-ci' in content):
                    raise ValueError(f'{source}: missing risk declaration at start of target')
                continue
            header, end, rest = content.removeprefix('/* rss-ci\n').partition('*/')
            data = tomllib.loads(header)
            if not end or '/* rss-ci' in rest or set(data) != {'risk_group'} or not data['risk_group']:
                raise ValueError(f'{source}: invalid risk header')
            for row in data['risk_group']:
                allowed = {'id', 'owner_package', 'namespace', 'inputs', 'inputs_feature', 'workspace_inputs',
                           'scale_inputs', 'scale_excludes', 'test_inputs', 'role', 'features', 'no_default_features', 'brokers', 'owns_containers'}
                if not isinstance(row, dict) or row.keys() - allowed:
                    raise ValueError(f'{source}: unknown risk field')
                identity, owner = row['id'], row['owner_package']
                role = row.get('role', 'regular')
                if (not re.fullmatch(r'[\w.-]+', identity) or owner not in members or
                        role not in ('regular', 'scale', 'measurement', 'child')):
                    raise ValueError(f'{source}: invalid group {identity!r}, owner or role')
                namespace = row.get('namespace', '')
                if namespace and not re.fullmatch(r'\w+(?:::\w+)*', namespace):
                    raise ValueError(f'{source}: invalid namespace {namespace}')
                owner_root = Path(members[owner]['manifest_path']).parent.relative_to(root)
                consumer_root = Path(member['manifest_path']).parent.relative_to(root)
                features = names(row.get('features', []), r'[\w+-]+')
                default = not row.get('no_default_features', False)
                brokers = names(row.get('brokers', []), r'amqp|kafka|mqtt')
                owns_containers = row.get('owns_containers', False)
                if type(owns_containers) is not bool:
                    raise ValueError(f'{source}: owns_containers must be a boolean')
                key = (owner, identity, package, default, tuple(features))
                if (type(row.get('no_default_features', False)) is not bool or
                        set(features) - member['features'].keys() or key in groups):
                    raise ValueError(f'{source}: duplicate id or invalid feature profile for {identity}')
                inputs_feature = row.get('inputs_feature')
                if 'inputs_feature' in row and (not isinstance(inputs_feature, str) or
                        inputs_feature not in members[owner]['features'] or not row.get('inputs')):
                    raise ValueError(f'{source}: invalid production feature for private inputs')
                groups[key] = dict(id=identity, owner_package=owner, consumer=package, binary=target['name'],
                    source=source.as_posix(), role=role, namespace=namespace, features=features, default=default,
                    inputs=paths(row.get('inputs', []), owner_root), inputs_feature=inputs_feature,
                    scale_inputs=paths(row.get('scale_inputs', []), owner_root),
                    scale_excludes=paths(row.get('scale_excludes', []), owner_root),
                    workspace_inputs=paths(row.get('workspace_inputs', []), PurePosixPath()),
                    test_inputs=paths(row.get('test_inputs', []), consumer_root), brokers=brokers,
                    owns_containers=owns_containers)
                for rule in (rule for field in ('inputs','test_inputs','scale_inputs','scale_excludes','workspace_inputs')
                             for rule in groups[key][field]):
                    if not (root / rule).exists() or (rule.endswith('/') != (root / rule).is_dir()):
                        raise ValueError(f'{source}: stale input rule {rule}')
    return groups


def feature_args(group):
    return ([] if group['default'] else ['--no-default-features']) + (
        ['--features', ','.join(group['features'])] if group['features'] else [])


def hits(path, rules):
    return any(path == rule or (rule.endswith('/') and path.startswith(rule)) for rule in rules)


def member(name, group):
    return not group['namespace'] or name.startswith(group['namespace'] + '::')
