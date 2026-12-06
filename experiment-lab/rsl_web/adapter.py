"""Keep already-running web workers compatible until their next restart."""

from .agentdojo.adapter import main

if __name__ == "__main__":
    main()
