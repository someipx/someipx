"""Configuration and safe numeric expressions for source parameter names."""
import ast
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def read_json(path):
    with Path(path).open(encoding='utf-8') as stream:
        return json.load(stream)


def write_json(path, value):
    # Reports can be inspected while running; replace only after a complete write.
    path = Path(path)
    temporary = path.with_name(path.name + '.tmp')
    try:
        with temporary.open('w', encoding='utf-8') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write('\n')
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


class Parameters:
    def __init__(self, config):
        self.config = config
        if 'assessment' not in config:
            raise ValueError('Declare assessment.protocol_baseline and assessment.find_response_mode')
        assessment = config['assessment']
        if set(assessment) != {'protocol_baseline', 'find_response_mode', 'find_without_unicast_flag', 'someip_receive_return_code'}:
            raise ValueError('assessment requires baseline, Find capability, and both receive policies')
        if assessment['protocol_baseline'] not in ('R4.1.3', 'R24-11'):
            raise ValueError('Unsupported protocol_baseline; use R4.1.3 or R24-11')
        if assessment['find_response_mode'] not in ('unicast', 'half_cycle_multicast'):
            raise ValueError('find_response_mode must be unicast or half_cycle_multicast')
        if assessment['find_without_unicast_flag'] not in ('ignore', 'multicast_reply'):
            raise ValueError('find_without_unicast_flag must be ignore or multicast_reply')
        if assessment['someip_receive_return_code'] not in ('full_byte', 'low_6_bits'):
            raise ValueError('someip_receive_return_code must be full_byte or low_6_bits')
        self.definitions = config['parameters']
        self.aliases = config['aliases']
        if self.definitions.keys() & self.aliases.keys():
            raise ValueError('Parameter defined both directly and as alias')
        for name in self.aliases:
            self.value(name)

    def value(self, name, visiting=()):
        if name in visiting:
            raise ValueError('Alias cycle: ' + ' -> '.join((*visiting, name)))
        if name in self.aliases:
            return self.value(self.aliases[name], (*visiting, name))
        if name not in self.definitions:
            raise ValueError('Unknown parameter: ' + name)
        return self.definitions[name]['value']

    def expression(self, expression, captures=None):
        captures = captures or {}
        expression = expression.replace('<', '').replace('>', '').strip()
        names = self.definitions.keys() | self.aliases.keys() | captures.keys()
        if expression in names:
            value = captures[expression] if expression in captures else self.value(expression)
            return value, ({expression} if value is None else set())
        # Include unfilled runtime variables so offline compilation can inspect
        # expressions without inventing their values.
        names |= set(re.findall(r'\bextracted\w*', expression))
        ordered = sorted(names, key=len, reverse=True)
        tokens, values, missing = [], {}, set()
        offset = 0
        while offset < len(expression):
            if expression[offset].isspace():
                offset += 1
                continue
            name = next((n for n in ordered if expression.startswith(n, offset)), None)
            if name is not None:
                key = 'p' + str(len(values))
                value = captures.get(name) if name.startswith('extracted') else self.value(name)
                if value is None:
                    missing.add(name)
                values[key] = value
                tokens.append(key)
                offset += len(name)
                continue
            number = re.match(r'(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?', expression[offset:])
            if number:
                tokens.append(number[0])
                offset += len(number[0])
            elif expression[offset] in '+-*/()':
                tokens.append(expression[offset])
                offset += 1
            else:
                raise ValueError('Unknown parameter/expression: ' + expression)
        try:
            tree = ast.parse(' '.join(tokens), mode='eval')
        except SyntaxError as error:
            raise ValueError('Invalid numeric expression: ' + expression) from error
        def evaluate(node):
            if isinstance(node, ast.Constant) and type(node.value) in (int, float):
                return node.value
            if isinstance(node, ast.Name) and node.id in values:
                value = values[node.id]
                if value is None:
                    return 0  # Only for checking expression syntax; never returned.
                if type(value) not in (int, float):
                    raise ValueError('Numeric expression requires numbers: ' + expression)
                return value
            if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
                return (-1 if isinstance(node.op, ast.USub) else 1) * evaluate(node.operand)
            if isinstance(node, ast.BinOp) and type(node.op) in (ast.Add, ast.Sub, ast.Mult, ast.Div):
                left, right = evaluate(node.left), evaluate(node.right)
                if isinstance(node.op, ast.Add): return left + right
                if isinstance(node.op, ast.Sub): return left - right
                if isinstance(node.op, ast.Mult): return left * right
                return left / right if right else 0 if missing else left / right
            raise ValueError('Unsupported expression: ' + expression)
        value = evaluate(tree.body)
        return (None if missing else value), missing

    def resolve(self, value, captures=None, observation=None):
        if not isinstance(value, dict):
            return value
        if 'field' in value:
            return observation.read(value['field'])
        result, missing = self.expression(value['expr'], captures)
        if missing:
            raise ValueError('Unconfigured parameters or unavailable captures: ' + ', '.join(sorted(missing)))
        return result

    def expanded(self, value, missing):
        if isinstance(value, dict):
            if set(value) == {'expr'}:
                resolved, absent = self.expression(value['expr'])
                missing.update(n for n in absent if not n.startswith('extracted'))
                return value if absent else resolved
            return {key: self.expanded(item, missing) for key, item in value.items()}
        if isinstance(value, list):
            return [self.expanded(item, missing) for item in value]
        return value


def payload(value):
    if not isinstance(value, str):
        raise ValueError('Serialized payload must be a hexadecimal string (empty string means no payload)')
    return bytes.fromhex(value.removeprefix('hex:'))
