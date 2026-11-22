import queue
import tkinter as tk

import customtkinter as ctk  # noqa: F401 - kept for the CustomTkinter UI

class View(ctk.CTk):
    def __init__(self, view_model = None):
        super().__init__()

        self.view_model = view_model

        self.geometry("1200x800")
        self.title('Project Glass')
        self.protocol("WM_DELETE_WINDOW", self.on_close)

        # Configure the grid layout (1x1)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # Permanent navigation frame
        self.tab_frame = ctk.CTkFrame(self, width=200)
        self.tab_frame.grid(
            row=0,
            column=0,
            sticky="ns",
            padx=10,
            pady=10,
        )

        self.tab_frame.grid_propagate(False)

        #Dynamic content frame
        self.content_frame = ctk.CTkFrame(self)
        self.content_frame.grid(
            row=0,
            column=1,
            sticky="nsew",
            padx=10,
            pady=10,
        )

        self.create_navigation()

        # Initial content
        self.show_traffic()


    def create_navigation(self):

        options = [
            ("Traffic", self.show_traffic),
            ("Devices", self.show_devices),
            ("Summary", self.show_summary),
            ("Settings", self.show_settings)
        ]

        #for each option and event make a label
        for name, callback in options:
            label = ctk.CTkLabel(
                self.tab_frame,
                text=name,
                cursor="hand2",
                font=("Arial", 12),
            )

            label.pack(fill="x", padx=10, pady=15)

            label.bind(
                "<Button-1>",
                lambda event, func=callback: func()
            )

    def clear_content(self):
        """
        Clears ONLY the content frame
        """
        for widget in self.content_frame.winfo_children():
            widget.destroy()

    def show_traffic(self):

        self.clear_content()

        ctk.CTkLabel(
            self.content_frame,
            text="Traffic Monitoring",
            font=("Arial", 24, "bold"),
        ).pack(pady=20)

    def show_devices(self):

        self.clear_content()

        ctk.CTkLabel(
            self.content_frame,
            text="Connected Devices",
            font=("Arial", 24, "bold"),
        ).pack(pady=20)

    def show_summary(self):

        self.clear_content()

        ctk.CTkLabel(
            self.content_frame,
            text="Traffic Summary",
            font=("Arial", 24, "bold"),
        ).pack(pady=20)

    def show_settings(self):

        self.clear_content()
        ctk.CTkLabel(
            self.content_frame,
            text="Settings",
            font=("Arial", 24, "bold"),
        ).pack(pady=20)

    def on_close(self):
        """
        procedure for closing when close the UI window
        """
        self.destroy()


if __name__ == "__main__":
    view = View()
    view.mainloop()