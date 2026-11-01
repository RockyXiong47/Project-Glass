import tkinter as tk
import tkinter.messagebox


class View:
    def __init__(self):
        self.root = tk.Tk()

        self.root.geometry('1200x1200')

        self.root.title('Project Glass')


        #Action Menu
        self.home_menu_bar = tk.Menu(self.root)
        # Option in on the top of the page
        self.file_menu = tk.Menu(self.home_menu_bar, tearoff = 0)
        self.config_menu = tk.Menu(self.home_menu_bar, tearoff = 0)

        #config dropdown options
        self.config_menu.add_command(label = "Example_close", command=quit)

        self.home_menu_bar.add_cascade(label = 'File', menu = self.file_menu)
        self.home_menu_bar.add_cascade(label = 'Config', menu = self.config_menu)

        self.root.config(menu = self.home_menu_bar)


        #Traffic List
        self.traffic_frame = tk.Frame(self.root)
        self.traffic_frame.pack(fill = tk.BOTH, expand = True, padx = 10, pady = 10)

        self.traffic_v_scrollbar = tk.Scrollbar(self.traffic_frame, orient = tk.VERTICAL)
        self.traffic_v_scrollbar.pack(side = tk.RIGHT, fill = tk.Y)


        self.traffic_h_scrollbar = tk.Scrollbar(self.traffic_frame, orient = tk.HORIZONTAL)
        self.traffic_h_scrollbar.pack(side = tk.BOTTOM, fill = tk.Y)

        self.traffic_list = tk.Listbox(self.traffic_frame, yscrollcommand = self.traffic_v_scrollbar.set, xscrollcommand = self.traffic_h_scrollbar.set)
        self.traffic_list.pack(side= tk.LEFT, fill = tk.BOTH, expand = True)

        self.traffic_v_scrollbar.config(command = self.traffic_list.yview)
        self.traffic_h_scrollbar.config(command = self.traffic_list.yview)

        """Change this after because this is just filler"""
        for i in range (100):
            self.traffic_list.insert(tk.END, f"Item number {i}")

        self.root.mainloop()




if __name__ == '__main__':
    view = View()