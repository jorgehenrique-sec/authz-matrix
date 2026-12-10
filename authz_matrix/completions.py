"""Completions de shell geradas a partir do parser (bash/zsh/fish).

Uso: ``authz-matrix completion bash >> ~/.bashrc`` (idem zsh/fish).
Geradas do argparse para nunca ficarem dessincronizadas das flags reais.
"""

from __future__ import annotations

SUBCOMMANDS = ["scan", "wizard", "completion", "update-cve-db"]


def _options(parser) -> list:
    opts = []
    for action in parser._actions:  # noqa: SLF001 - introspecção do argparse
        opts.extend(action.option_strings)
    return sorted(set(opts))


def completion_script(shell: str, parser) -> str:
    opts = _options(parser)
    words = " ".join(SUBCOMMANDS + opts)
    if shell == "bash":
        return (
            "# authz-matrix — completion bash\n"
            "_authz_matrix() {\n"
            f'  local cur="${{COMP_WORDS[COMP_CWORD]}}"\n'
            f'  COMPREPLY=( $(compgen -W "{words}" -- "$cur") )\n'
            "}\n"
            "complete -F _authz_matrix authz-matrix\n")
    if shell == "zsh":
        listed = " ".join(f"'{w}'" for w in SUBCOMMANDS + opts)
        return (
            "#compdef authz-matrix\n"
            "_authz_matrix() {\n"
            f"  local -a options=({listed})\n"
            "  _describe 'authz-matrix' options\n"
            "}\n"
            "_authz_matrix \"$@\"\n")
    if shell == "fish":
        lines = ["# authz-matrix — completion fish"]
        for sub in SUBCOMMANDS:
            lines.append(
                f"complete -c authz-matrix -n '__fish_use_subcommand' "
                f"-a {sub}")
        for opt in opts:
            if opt.startswith("--"):
                lines.append(f"complete -c authz-matrix -l {opt[2:]}")
            elif opt.startswith("-") and len(opt) == 2:
                lines.append(f"complete -c authz-matrix -s {opt[1]}")
        return "\n".join(lines) + "\n"
    raise ValueError(f"shell desconhecido {shell!r} (use bash, zsh ou fish)")
