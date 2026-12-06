"""Entry point for HisnVault — Password Storage System."""

from hisnvault.ui.main_window import HisnVaultApp


def main() -> None:
    app = HisnVaultApp()
    app.run()


if __name__ == "__main__":
    main()
