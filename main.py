import sys

from appdata_cleaner.ui import AppDataInspectorApp, enable_windows_dpi_awareness, launch_app


def main() -> None:
    if "--self-test" in sys.argv:
        enable_windows_dpi_awareness()
        app = AppDataInspectorApp()
        app.withdraw()
        app.update_idletasks()
        app.destroy()
        return
    launch_app()


if __name__ == "__main__":
    main()
