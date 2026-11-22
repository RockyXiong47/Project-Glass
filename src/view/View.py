import queue
import tkinter as tk

import customtkinter as ctk  # noqa: F401 - kept for the CustomTkinter UI


class View:
    # holds all the pages and initializes them.
    def __init__(self, view_model = None):
        self.view_model = view_model

        self.traffic_queue = view_model.traffic_queue if view_model is not None else queue.Queue()

        self.root = tk.Tk()
        self.root.geometry('1200x800')
        self.root.title('Project Glass')


        self.traffic_objects = []


        # Pages
        self._create_pages()
        self._create_menu()

        self.create_home_page()
        self.create_traffic_detail_page()
        self.create_config_page()
        self.create_traffic_summery_page()

        self.show_page(self.home_page)
        self.root.after(100, self._poll_queue)


    # starts the view
    def run(self):
        self.root.mainloop()

    # creates a back button so we don't have to repeat it over and over again
    def create_back_button(self, frame):
        tk.Button(self.traffic_detail_page, text="Black",
                  command=lambda: self.show_page(self.home_page)
                  ).pack(pady=10)
        # note should later make a tracking with stack for last page for back button

    # initialzies the page frames
    def _create_pages(self):
        self.home_page = tk.Frame(self.root)
        self.traffic_summery_page = tk.Frame(self.root)
        self.config_page = tk.Frame(self.root)
        self.traffic_detail_page = tk.Frame(self.root)

        for page in (self.home_page, self.traffic_summery_page,
                     self.config_page, self.traffic_detail_page):
            page.place(x = 0, y = 0, relwidth = 1, relheight = 1)

    # the top menu containing simple things
    def _create_menu(self):
        menu_bar = tk.Menu(self.root)

        navigation_menu = tk.Menu(menu_bar, tearoff=0)
        navigation_menu.add_command(label = "Home",
                                    command = lambda: self.show_page(self.home_page))
        navigation_menu.add_command(label = "Traffic Summery",
                                    command = lambda: self.show_page(self.traffic_summery_page))

        file_menu = tk.Menu(menu_bar, tearoff=0)

        config_menu = tk.Menu(menu_bar, tearoff=0)
        config_menu.add_command(label = "Config",
                                command = lambda: self.show_page(self.config_page))

        menu_bar.add_cascade(label = "Navigation", menu = navigation_menu)
        menu_bar.add_cascade(label = "File", menu = file_menu)
        menu_bar.add_cascade(label = "Config", menu = config_menu)
        self.root.config(menu = menu_bar)

    # will display the page we put in the argument
    def show_page(self, page):
        page.tkraise()

    # initializes the Home Page
    def create_home_page(self):
        tk.Label(self.home_page,
                 text = "Project Glass - Home",
                 font = ("Arial", 24)
                 ).pack(pady = 20)

        # Traffic List
        frame = tk.Frame(self.home_page)
        frame.pack(fill = tk.BOTH, expand = True, pady = 10, padx = 10)

        v_scroll =tk.Scrollbar(frame, orient = tk.VERTICAL)
        v_scroll.pack(side = tk.RIGHT, fill = tk.Y)
        h_scroll = tk.Scrollbar(frame, orient = tk.HORIZONTAL)
        h_scroll.pack(side = tk.BOTTOM, fill = tk.X)

        self.traffic_list = tk.Listbox(frame,
                                       yscrollcommand = v_scroll.set,
                                       xscrollcommand = h_scroll.set,)
        self.traffic_list.pack(side=tk.LEFT, fill = tk.BOTH, expand = True)
        v_scroll.config(command = self.traffic_list.yview)
        h_scroll.config(command = self.traffic_list.xview)

        self.traffic_list.bind("<Double-Button-1>", self.on_traffic_select)

    #initializes the traffic detail page
    def create_traffic_detail_page(self):
        tk.Label(self.traffic_detail_page,
                 text = "Traffic Detail",
                 font = ("Arial", 24)).pack(pady = 20)

        self.detail_frame = tk.Frame(self.traffic_detail_page)
        self.detail_frame.pack(fill = tk.X, expand = True, pady = 10, padx = 10)

    """to be developed we don't have a concrete config idea yet"""
    def create_config_page(self):
        tk.Label(self.config_page,
                 text = "Config",
                 font = ("Arial", 24)).pack(pady = 20)

    """to be developed and put where traffic generally gos and come from"""
    def create_traffic_summery_page(self):
        tk.Label(self.traffic_summery_page,
                 text = "Traffic Summery",
                 font = ("Arial", 24)).pack(pady = 20)

    # allows for list select
    def on_traffic_select(self, event):
        selection = self.traffic_list.curselection()
        if not selection:
            return
        self.show_traffic_detail(self.traffic_objects[selection[0]])

    #gets all the details from the traffic object selected
    def show_traffic_detail(self, traffic_object):
        for widget in self.traffic_detail_page.winfo_children():
            widget.destroy()

        for key, value in traffic_object.to_dict().items():
            tk.Label(self.traffic_detail_page, text=f"{key}: {value}",
                     anchor="w").pack(fill=tk.X, pady=2)

        self.create_back_button(self.traffic_detail_page)

        self.show_page(self.traffic_detail_page)

    # will add object into the object list and the traffic display list
    def add_traffic_Object(self, traffic_object):
        self.traffic_objects.append(traffic_object)
        self.traffic_list.insert(
            tk.END, f"{traffic_object.source_IP} -> {traffic_object.destination_IP}")


    # Checks to see if there are any objects being added to the list and adds them into the view
    def _poll_queue(self):
        try:
            while True:
                self.add_traffic_Object(self.traffic_queue.get_nowait())
        except queue.Empty:
            pass
        self.root.after(100, self._poll_queue)


if __name__ == '__main__':
    import threading
    import time

    from src.object_class.TrafficObject import TrafficObject

    def fake_feed():
        for i in range(100):
            time.sleep(1)
            view.traffic_queue.put(TrafficObject(
                device_name = f"device {i}", source_IP = "192.168.1.10",
                destination_IP = f"10.0.0.{i}", port=443,
                protocol = "TCP", time_stamp = "2026-11-01 08:30:00"
            ))

    threading.Thread(target=fake_feed, daemon=True).start()

    view = View()
    view.add_traffic_Object(traffic_object = TrafficObject(
        device_name = "device1", # this shouldn't do anything yet
        source_IP="192.168.1.10",
        destination_IP="192.168.1.20",
        port=443,
        protocol="TCP",
        time_stamp="2026-11-01 08:30:00"
    ))

    view.run()