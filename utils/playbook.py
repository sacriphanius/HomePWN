import json
from pathlib import Path
from typing import Any, Callable, Dict, List

class PlaybookRunner:

    def __init__(self, executor: Callable[[str, Dict[str, Any]], Any]) -> None:
        self.executor = executor

    @staticmethod
    def load(playbook_path: str) -> Dict[str, Any]:
        path = Path(playbook_path)
        raw = path.read_text(encoding='utf-8')
        if path.suffix.lower() in {'.yaml', '.yml'}:
            try:
                import yaml
            except ImportError as exc:
                raise RuntimeError('PyYAML is required to load YAML playbooks.') from exc
            data = yaml.safe_load(raw)
        else:
            data = json.loads(raw)
        if not isinstance(data, dict) or 'steps' not in data:
            raise ValueError("Playbook must be a mapping containing a 'steps' list.")
        return data

    def run(self, playbook_path: str) -> List[Dict[str, Any]]:
        playbook = self.load(playbook_path)
        results: List[Dict[str, Any]] = []
        for idx, step in enumerate(playbook.get('steps', []), start=1):
            module_name = step.get('module')
            if not module_name:
                raise ValueError(f"Step {idx} is missing required 'module' field.")
            options = step.get('options', {})
            output = self.executor(module_name, options)
            results.append({'step': idx, 'module': module_name, 'result': output})
        return results
