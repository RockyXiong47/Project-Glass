import tkinter as tk
import tkinter.messagebox


class View:
    def __init__(self):
        self.root = tk.Tk()

        self.root.geometry('1200x1200')

        self.root.title('Project Glass')


        self.root.mainloop()


if __name__ == '__main__':
    view = View()