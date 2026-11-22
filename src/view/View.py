import queue
from tkinter import ttk

import customtkinter as ctk  # noqa: F401 - kept for the CustomTkinter UI

from src.view.ViewModel import ViewModel

MAX_TABLE_ROWS = 1000   # oldest rows are dropped past this
EVENTS_PER_TICK = 200   # batches handled per UI tick, so one tick stays short
TICK_MS = 100


class View(ctk.CTk):
    """
    The main view of the application
    """
    def __init__(self, view_model = None):
        super().__init__()

        self.view_model: ViewModel = view_model

        # Only exists while the Traffic page is showing
        self.traffic_tree: ttk.Treeview | None = None
        self.details_label: ctk.CTkLabel | None = None
        self._row_objects = {}   # table row id -> TrafficObject

        # The polling threads put new data here; only the Tk thread touches widgets
        self._ui_events: queue.Queue = queue.Queue()
        self._drain_job = None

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

        if self.view_model is not None:
            # Called on the polling threads, so it only queues the data
            self.view_model.subscribe_data_changed(
                lambda traffic, alerts: self._ui_events.put((traffic, alerts))
            )

        self._drain_job = self.after(TICK_MS, self._drain_events)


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
        # forget the widgets that are about to be destroyed, so late data doesn't touch them
        self.traffic_tree = None
        self.details_label = None
        self._row_objects.clear()

        for widget in self.content_frame.winfo_children():
            widget.destroy()

    def insert_row(self, traffic):
        """
        Add one traffic row at the top of the table (does nothing if the table isn't showing)
        """
        if self.traffic_tree is None or self.view_model is None:
            return

        row_id = self.traffic_tree.insert(
            "", 0, values=self.view_model.row_values(traffic)
        )
        self._row_objects[row_id] = traffic

    def _trim_table(self):
        """Drop the oldest rows (they are at the bottom) past MAX_TABLE_ROWS."""
        if self.traffic_tree is None:
            return

        for row_id in self.traffic_tree.get_children()[MAX_TABLE_ROWS:]:
            self.traffic_tree.delete(row_id)
            self._row_objects.pop(row_id, None)

    def create_treeview(self, column_config):
        """
        Builds the traffic table; column_config is {attr_name: (Header, Width)}
        """
        container = ctk.CTkFrame(self.content_frame)
        container.pack(fill="both", expand=True, padx=10, pady=10)

        tree = ttk.Treeview(container, columns=list(column_config), show="headings")

        for attr, (header, width) in column_config.items():
            tree.heading(attr, text=header)
            tree.column(attr, width=width, stretch=False)

        scrollbar = ttk.Scrollbar(container, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)

        scrollbar.pack(side="right", fill="y")
        tree.pack(side="left", fill="both", expand=True)

        return tree

    def show_traffic(self):

        self.clear_content()

        ctk.CTkLabel(
            self.content_frame,
            text="Traffic Monitoring",
            font=("Arial", 24, "bold"),
        ).pack(pady=20)

        if self.view_model is None:
            return

        self.traffic_tree = self.create_treeview(self.view_model.column_config)
        self.traffic_tree.bind("<<TreeviewSelect>>", self.on_row_selected)

        details_frame = ctk.CTkFrame(
            self.content_frame,
            fg_color=("gray85", "gray20"),
            corner_radius=6
        )
        details_frame.pack(fill="x", padx=10, pady=10)

        self.details_label = ctk.CTkLabel(
            details_frame,
            text="Select a row to see its details",
            justify="left",
            wraplength=700,
            anchor="w",
        )
        self.details_label.pack(fill="x", padx=10, pady=10)

        # fill the table with what is already stored: oldest first, so the newest ends up on top
        for traffic in self.view_model.get_recent_traffic(MAX_TABLE_ROWS):
            self.insert_row(traffic)

    def on_row_selected(self, _event=None):
        if self.traffic_tree is None or self.details_label is None:
            return

        selection = self.traffic_tree.selection()
        if not selection:
            return

        traffic = self._row_objects.get(selection[0])
        if traffic is None:
            return

        self.details_label.configure(
            text="\n".join(f"{key}: {value}" for key, value in traffic.to_dict().items())
        )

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

    def _drain_events(self):
        """
        Runs on the Tk thread every TICK_MS: moves queued data from the polling threads into the table
        """
        try:
            self._process_pending_events()
        finally:
            # always schedule the next tick, or one error would freeze the table for good
            self._drain_job = self.after(TICK_MS, self._drain_events)

    def _process_pending_events(self):
        try:
            for _ in range(EVENTS_PER_TICK):
                traffic, _alerts = self._ui_events.get_nowait()

                # only the newest rows can fit in the table anyway
                for item in traffic[-MAX_TABLE_ROWS:]:
                    self.insert_row(item)

        except queue.Empty:
            pass

        self._trim_table()

    def on_close(self):
        """
        procedure for closing when close the UI window
        """
        if self._drain_job is not None:
            self.after_cancel(self._drain_job)
            self._drain_job = None

        try:
            if self.view_model is not None:
                self.view_model.shutdown()   # stops polling and saves traffic, names and positions
        finally:
            self.destroy()


if __name__ == "__main__":
    view = View()
    view.mainloop()
