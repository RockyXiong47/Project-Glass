import tkinter as tk
import tkinter.messagebox


class View:
    def __init__(self):
        self.root = tk.Tk()

        self.root.geometry('1200x1200')

        self.root.title('Project Glass')


        #Create Pages
        pages = []
        self.home_page = tk.Frame(self.root)
        pages.append(self.home_page)

        self.traffic_summery_page = tk.Frame(self.root)
        pages.append(self.traffic_summery_page)

        self.config_page = tk.Frame(self.root)
        pages.append(self.config_page)

        #Position pages on top of each other
        for page in pages:
            page.place(x=0, y=0, relwidth=1, relheight=1)

        """Create top Menu"""
        #Action Menu
        self.home_menu_bar = tk.Menu(self.root)

        # Option in on the top of the page
        self.navigation_menu = tk.Menu(self.home_menu_bar, tearoff = 0)
        self.file_menu = tk.Menu(self.home_menu_bar, tearoff = 0)
        self.config_menu = tk.Menu(self.home_menu_bar, tearoff = 0)

        #config navigation dropdown options
        self.navigation_menu.add_command(
            label = 'Home',
            command = lambda: self.show_page(self.home_page))

        self.navigation_menu.add_command(
            label='Traffic Details',
            command=lambda: self.show_page(self.traffic_summery_page))

        #config config dropdown menu
        self.config_menu.add_command(
            label = 'Config',
            command = lambda: self.show_page(self.config_page)
        )


        self.home_menu_bar.add_cascade(label = 'Navigation', menu = self.navigation_menu)
        self.home_menu_bar.add_cascade(label = 'File', menu = self.file_menu)
        self.home_menu_bar.add_cascade(label = 'Config', menu = self.config_menu)

        self.root.config(menu = self.home_menu_bar)


        """Initialize the Pages"""
        #Create the pages
        self.create_home_page()
        self.create_traffic_detail_page()


        #start with home page
        self.show_page(self.home_page)

        self.root.mainloop()




    def show_page(self, page):
        page.tkraise()

    # Home Page
    def create_home_page(self):
        tk.Label(self.home_page,
                 text = "Project Glass - Home",
                 font = ("Arial", 24)
                 ).pack(pady = 20)

        # Traffic List
        self.traffic_frame = tk.Frame(self.home_page)
        self.traffic_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        self.traffic_v_scrollbar = tk.Scrollbar(self.traffic_frame, orient=tk.VERTICAL)
        self.traffic_v_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        self.traffic_h_scrollbar = tk.Scrollbar(self.traffic_frame, orient=tk.HORIZONTAL)
        self.traffic_h_scrollbar.pack(side=tk.BOTTOM, fill=tk.X)

        self.traffic_list = tk.Listbox(self.traffic_frame, yscrollcommand=self.traffic_v_scrollbar.set,
                                       xscrollcommand=self.traffic_h_scrollbar.set)
        self.traffic_list.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        self.traffic_v_scrollbar.config(command=self.traffic_list.yview)
        self.traffic_h_scrollbar.config(command=self.traffic_list.xview)

        """Change this after because this is just filler"""
        for i in range(100):
            self.traffic_list.insert(tk.END, f"Item number {i}")


    def create_traffic_detail_page(self):
        tk.Label(self.traffic_summery_page,
                 text = "Traffic Detail",
                 font = ("Arial", 24)
                 ).pack(pady = 20)


    def create_config_page(self):
        tk.Label(self.config_page,
                 text = "Config",
                 font = ("Arial", 24))

    def create_traffic_summery_page(self):
        tk.Label(self.traffic_summery_page,
                 text = "Traffic Summery",
                 font = ("Arial", 24))

if __name__ == '__main__':
    view = View()