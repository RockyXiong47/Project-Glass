import queue
import tkinter as tk
from tkinter import ttk

import customtkinter as ctk

from src.view.ViewModel import ViewModel
from src.object_class.TrafficObject import TrafficObject

MAX_TABLE_ROWS = 1000   # oldest rows are dropped past this
EVENTS_PER_TICK = 200   # batches handled per UI tick, so one tick stays short
TICK_MS = 100
MAX_UI_QUEUE_SIZE = 1000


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
        self._ui_events: queue.Queue = queue.Queue(maxsize=MAX_UI_QUEUE_SIZE)
        self._pending_traffic = []
        self._drain_job = None

        self.geometry("1200x800")
        self.title('Project Glass')

        self.protocol("WM_DELETE_WINDOW", self.on_close)

        # Configure the grid layout (1x1)
        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # Permanent navigation frame
        self.tab_frame = ctk.CTkFrame(self, width=300)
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

        #Bottom option frame
        self.options_frame = ctk.CTkFrame(self)
        self.options_frame.grid(
            row=1,
            column=0,
            columnspan=2,
            sticky="nsew",
            padx=10,
            pady=10,
        )

        # Build Navigation
        self.create_navigation()

        # Initial content page
        self.show_traffic()

        # Subscribe to ViewModel updates
        if self.view_model is not None:
            self._unsubscribe_data = (
                self.view_model.subscribe_data_changed(
                    self.queue_ui_events
                )
            )


        # Begin processing queued UI events
        self._drain_job = self.after(
            TICK_MS,
            self._drain_events
        )


    # ---------------------------------------------------------
    # NAVIGATION
    # ---------------------------------------------------------

    def create_navigation(self):
        """
        Creates the permanent navigation buttons.
        """

        title = ctk.CTkLabel(
            self.tab_frame,
            text="Project Glass",
            font=("Arial", 24, "bold"),
        )

        title.pack(padx=10, pady=10)

        options = [
            ("Traffic", self.show_traffic),
            ("Device", self.show_devices),
            ("Summary", self.show_summary),
            ("Settings", self.show_settings),
            ("Train Model", self.view_model.train_model_button()),
            ("Score All", self.view_model.score_all_button())
        ]

        for name, callback in options:
            button = ctk.CTkButton(
                self.tab_frame,
                text=name,
                command=callback,
                anchor="w"
            )

            button.pack(
                fill="x",
                padx=10,
                pady=10
            )

    # ---------------------------------------------------------
    # CONTENT MANAGEMENT
    # ---------------------------------------------------------
    def clear_content(self):
        """
        Clears ONLY the dynamic content frame
        """
        # forget the widgets that are about to be destroyed, so late data doesn't touch them
        self.traffic_tree = None
        self.details_label = None

        self._row_objects.clear()

        for widget in self.content_frame.winfo_children():
            widget.destroy()

    # ---------------------------------------------------------
    # TRAFFIC TABLE
    # ---------------------------------------------------------
    def create_treeview(self, column_config):
        """
        Builds the traffic table; column_config is {attr_name: (Header, Width)}
        """
        container = ctk.CTkFrame(self.content_frame)

        container.pack(
            fill="both",
            expand=True,
            padx=10,
            pady=10
        )

        tree = ttk.Treeview(
            container,
            columns=list(column_config),
            show="headings"
        )

        for attr, (header, width) in column_config.items():
            tree.heading(
                attr,
                text=header
            )
            tree.column(
                attr,
                width=width,
                stretch=False
            )
        # Vertical scrollbar
        scrollbar_y = ttk.Scrollbar(container, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scrollbar_y.set)

        # Horizontal scrollbar
        scrollbar_x = ttk.Scrollbar(container, orient="horizontal", command=tree.xview)

        tree.configure(
            yscrollcommand=scrollbar_y.set,
            xscrollcommand=scrollbar_x.set
        )

        scrollbar_y.pack(side="right", fill="y")
        scrollbar_x.pack(side="bottom", fill="x")

        tree.pack(side="left", fill="both", expand=True)

        return tree


    def insert_row(self, traffic):
        """
        Add one traffic row at the top of the table (does nothing if the table isn't showing)
        """
        if self.traffic_tree is None:
            return

        if self.view_model is None:
            return

        row_id = self.traffic_tree.insert(
            "",
            0,
            values=self.view_model.row_values(traffic),
        )

        self._row_objects[row_id] = traffic

    def _trim_table(self):
        """Drop the oldest rows (they are at the bottom) past MAX_TABLE_ROWS."""
        if self.traffic_tree is None:
            return

        rows = self.traffic_tree.get_children()

        for row_id in rows[MAX_TABLE_ROWS:]:
            self.traffic_tree.delete(row_id)

            self._row_objects.pop(
                row_id,
                None
            )

    # ---------------------------------------------------------
    # TRAFFIC PAGE
    # ---------------------------------------------------------
    def show_traffic(self):
        """
        Displays the traffic monitoring page.
        """
        self.clear_content()

        title = ctk.CTkLabel(
            self.content_frame,
            text="Traffic Monitoring",
            font=("Arial", 24, "bold"),
        )

        title.pack(pady=20)

        if self.view_model is None:
            return

        self.traffic_tree = self.create_treeview(
            self.view_model.column_config,
        )

        self.traffic_tree.bind(
            "<<TreeviewSelect>>",
            self.on_row_selected
        )

        # Details panel
        details_frame = ctk.CTkFrame(
            self.content_frame,
            fg_color=("gray85", "gray20"),
            corner_radius=6
        )

        details_frame.grid_columnconfigure(0, weight=1)

        self.details_label = ctk.CTkLabel(
            details_frame,
            text="Select a row to see its details",
            justify="left",
            wraplength= 850,
            anchor="w",
        )

        self.details_label.pack(
            fill="x",
            padx=10,
            pady=10
        )

        # Populate existing traffic
        # Oldest first so the newest ends up at the top
        existing_traffic = self.view_model.get_recent_traffic(
            MAX_TABLE_ROWS
        )

        for traffic in existing_traffic:
            self.insert_row(traffic)

        self._trim_table()



    def on_row_selected(self, _event=None):
        """
        Displays the selected Traffic object's details
        """
        if self.traffic_tree is None:
            return

        if self.details_label is None:
            return

        selection = self.traffic_tree.selection()

        if not selection:
            return

        traffic = self._row_objects.get(selection[0])

        if traffic is None:
            return

        details = "\n".join(
            f"{key}: {value}"
            for key, value in traffic.to_dict().items()
        )

        self.details_label.pack(
            text=details
        )

    # ---------------------------------------------------------
    # DEVICES PAGE
    # ---------------------------------------------------------
    def show_devices(self):
        """
        Displays connected network devices.

        Device data should eventually come from the ViewModel.
        """

        self.clear_content()

        title = ctk.CTkLabel(
            self.content_frame,
            text="Connected Devices",
            font=("Arial", 24, "bold"),
        )

        title.pack(pady=20)

        ctk.CTkLabel(
            self.content_frame,
            text = "Device information will appear here."
        ).pack(pady=20)

    # ---------------------------------------------------------
    # SUMMARY PAGE
    # ---------------------------------------------------------
    def show_summary(self):
        """
        Displays network traffic statistics and anomalies.
        """

        self.clear_content()

        title = ctk.CTkLabel(
            self.content_frame,
            text="Traffic Summary",
            font=("Arial", 24, "bold")
        )

        title.pack(pady=20)

        ctk.CTkLabel(
            self.content_frame,
            text="Network statistics and anomaly summaries will appear here."
        ).pack(pady=10)

    # ---------------------------------------------------------
    # SETTINGS PAGE
    # ---------------------------------------------------------
    def show_settings(self):
        """
        Displays application settings.
        """

        self.clear_content()

        title = ctk.CTkLabel(
            self.content_frame,
            text="Settings",
            font=("Arial", 24, "bold")
        )

        title.pack(pady=20)

        ctk.CTkLabel(
            self.content_frame,
            text="Application settings will appear here."
        ).pack(pady=10)

    # ---------------------------------------------------------
    # UI EVENT QUEUE
    # ---------------------------------------------------------
    def queue_ui_events(self, traffic, alerts):
        """
        Called by ViewModel polling threads.

        This method must NOT access Tkinter widgets.
        It only places data into the thread-safe queue
        """
        try:
            self._ui_events.put_nowait(
                (traffic, alerts)
            )
        except queue.Empty:
            # Log that UI events were dropped
            pass

    def _drain_events(self):
        """
        Runs on the Tkinter thread.

        Processes queued events and schedules the next tick.
        """

        try:
            self._process_pending_events()

        finally:
            # Continue processing while the window exists
            if self.winfo_exists():
                self._drain_job = self.after(
                    TICK_MS,
                    self._drain_events
                )

    def _process_pending_events(self):
        """
        Processes a limited number of traffic objects
        per UI tick.
        """

        processed = 0

        while processed < EVENTS_PER_TICK:

            # Process traffic already removed from a queue batch
            if not self._pending_traffic:

                try:
                    traffic, _alerts = self._ui_events.get_nowait()

                except queue.Empty:
                    break

                self._pending_traffic.extend(traffic)

            if not self._pending_traffic:
                continue

            item = self._pending_traffic.pop(0)

            self.insert_row(item)

            processed += 1

        self._trim_table()

    # ---------------------------------------------------------
    # APPLICATION SHUTDOWN
    # ---------------------------------------------------------
    def on_close(self):
        """
        procedure for closing when close the UI window
        """
        # stop scheduled UI updates
        if self._drain_job is not None:

            self.after_cancel(
                self._drain_job
            )

        # Unsubscribe from ViewModel notifications
        if self._unsubscribe_data is not None:

            self._unsubscribe_data()

            self._unsubscribe_data = None

        self.destroy()

if __name__ == "__main__":
    view = View()
    view.mainloop()
