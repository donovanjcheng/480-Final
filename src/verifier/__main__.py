import argparse
from importlib.metadata import version


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Healthcare OT maintenance verifier (project scaffold)."
    )
    parser.add_argument(
        "--version", action="version", version=version("healthcare-ot-verifier")
    )
    parser.parse_args()
    parser.print_help()


if __name__ == "__main__":
    main()
