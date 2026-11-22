import queue
import tkinter as tk
from tkinter import ttk

import customtkinter as ctk  # noqa: F401 - kept for the CustomTkinter UI

from src.view.ViewModel import ViewModel


class View(ctk.CTk):
    """
    The main view of the application
    """
    def __init__(self, view_model = None):
        super().__init__()

        self.view_model: ViewModel = view_model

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

        #Dynamic option frame
        self.options_frame = ctk.CTkFrame(self)
        self.options_frame.grid(
            row=1,
            column=0,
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

    def insert_row(parent_id):
        pass

    def create_treeview(self, traffic_list, attr_names):
        tree = ttk.Treeview(self.content_frame, show="tree headings")
        tree.column("#0", width=110, stretch=False)

        #3. Dynamically generate header from the attribute names
        for attr in attr_names:
            clean_header = attr.replace("_", " ").title()
            tree.heading(attr, text=clean_header)
            tree.column(attr, width=110, stretch=False)

        tree.pack(fill="both", expand=True)




    def show_traffic(self):

        self.clear_content()

        ctk.CTkLabel(
            self.content_frame,
            text="Traffic Monitoring",
            font=("Arial", 24, "bold"),
        ).pack(pady=20)

        header_btn = ctk.CTkButton(
            self.content_frame,
        )

        details_frame = ctk.CTkFrame(
            self.content_frame,
            fg_color=("gray85", "gray20"),
            corner_radius=6
        )
        details_label = ctk.CTkLabel(
            details_frame,
            text="Details",
            justify="left",
            wraplength=320,
            anchor="w",
        )
        details_label.pack(fill="x", padx=10, pady=10)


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