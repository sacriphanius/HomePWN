import argparse
import importlib.util
from os import chdir, getcwd, name, system, walk
from os.path import abspath, dirname, join
from pathlib import Path
from typing import Any, Dict, List, Optional

class Shell:

    def __init__(self) -> None:
        from utils.color_palette import ColorSelected, colors_terminal
        from utils.command_parser import CommandParser
        from utils.shell_options import ShellOptions
        home = dirname(abspath(__file__))
        if home != getcwd():
            chdir(home)
        self.command_parser = CommandParser()
        self.shell_options = ShellOptions.get_instance()
        self.color_selected = ColorSelected(colors_terminal['dark'])

    def console(self) -> None:
        from utils.banner import banner
        from utils.prompt import prompt
        banner()
        while True:
            try:
                module_name = self.command_parser.get_module_name()
                options = self.shell_options.get_shell_options()
                user_input = prompt(options, module_name).strip(' ')
                self.command_parser.parser(user_input)
            except KeyboardInterrupt:
                print('CTRL^C')

def discover_modules(modules_dir: str='modules') -> List[str]:
    found: List[str] = []
    for root, _, files in walk(modules_dir):
        for fname in files:
            if fname.endswith('.py') and (not fname.startswith('_')):
                rel = join(root, fname).replace('\\', '/')
                found.append(rel.removeprefix(f'{modules_dir}/').removesuffix('.py'))
    return sorted(found)

def run_headless_module(module_name: str, options: Dict[str, Any]) -> Any:
    module_path = Path('modules') / f'{module_name}.py'
    if not module_path.exists():
        raise FileNotFoundError(f'Module not found: {module_path}')
    spec = importlib.util.spec_from_file_location(f"homepwn_mod_{module_name.replace('/', '_')}", module_path)
    if spec is None or spec.loader is None:
        raise ImportError(f'Could not load module spec for {module_path}')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if hasattr(mod, 'run_headless'):
        return mod.run_headless(options)
    if hasattr(mod, 'Module'):
        instance = mod.Module()
        for key, val in options.items():
            if hasattr(instance, 'set_option'):
                instance.set_option(key, val)
        return instance.run()
    raise AttributeError(f"Module {module_name} does not expose 'run_headless' or 'Module'.")

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog='homePwn', description='HomePWN - Swiss Army Knife for IoT Pentesting')
    parser.add_argument('--list-modules', action='store_true', help='List available modules and exit')
    parser.add_argument('--module', '-m', help='Run a specific module in headless mode (e.g. discovery/tls-audit)')
    parser.add_argument('--set', '-s', action='append', default=[], metavar='KEY=VALUE', help='Set a module option for headless execution')
    parser.add_argument('--playbook', '-p', help='Execute a YAML/JSON audit playbook')
    parser.add_argument('--export', '-e', help='Export workspace report as FORMAT:PATH (formats: json, csv, md, html)')
    parser.add_argument('--db', default='utildata/workspace.db', help='Path to SQLite workspace database')
    return parser

def _parse_kv_options(pairs: List[str]) -> Dict[str, str]:
    parsed: Dict[str, str] = {}
    for item in pairs:
        if '=' not in item:
            raise ValueError(f"Invalid option '{item}'. Expected KEY=VALUE.")
        key, val = item.split('=', 1)
        parsed[key.strip()] = val.strip()
    return parsed

def main(argv: Optional[List[str]]=None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.list_modules:
        for mod in discover_modules():
            print(mod)
        return 0
    if args.module:
        options = _parse_kv_options(args.set)
        run_headless_module(args.module, options)
    elif args.playbook:
        from utils.playbook import PlaybookRunner
        runner = PlaybookRunner(run_headless_module)
        runner.run(args.playbook)
    elif args.export:
        pass
    else:
        system('cls' if name == 'nt' else 'clear')
        Shell().console()
        return 0
    if args.export:
        from utils.reporter import ReportExporter
        from utils.workspace import WorkspaceManager
        if ':' not in args.export:
            raise ValueError('Export argument must be FORMAT:PATH (e.g. json:reports/audit.json)')
        fmt, out_path = args.export.split(':', 1)
        exporter = ReportExporter(WorkspaceManager(args.db))
        exporters = {'json': exporter.export_json, 'csv': exporter.export_csv, 'md': exporter.export_markdown, 'html': exporter.export_html}
        if fmt.lower() not in exporters:
            raise ValueError(f"Unsupported export format '{fmt}'. Choose from: {', '.join(exporters)}")
        exporters[fmt.lower()](out_path)
    return 0
if __name__ == '__main__':
    raise SystemExit(main())
