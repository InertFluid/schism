"""CLI: python -m system.run "your task here" """

import sys

from system.orchestrator import run_task


def main() -> None:
    if len(sys.argv) < 2:
        print('Usage: python -m system.run "your task here"', file=sys.stderr)
        sys.exit(1)
    task = " ".join(sys.argv[1:])
    answer = run_task(task)
    print("\n=== FINAL ANSWER ===")
    print(answer)


if __name__ == "__main__":
    main()
