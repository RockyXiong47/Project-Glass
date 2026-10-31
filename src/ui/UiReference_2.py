import tkinter as tk
from tkinter import messagebox as mbox


class MyGui:

    def __init__(self):
        self.root = tk.Tk()

        # Create a top menu bar
        self.menubar = tk.Menu(self.root)

        #tearoff = 0 makes it so there isn't a line on the top
        self.filemenu = tk.Menu(self.menubar, tearoff=0)

        #adds dropdown options fo the filmenu
        self.filemenu.add_command(label ="Close", command = self.on_closing)
        self.filemenu.add_separator() # this just adds a blank separator
        self.filemenu.add_command(label ="Close without question", command = quit)

        self.actionmenu = tk.Menu(self.menubar, tearoff=0)
        self.actionmenu.add_command(label ="Show Message", command = self.show_message)

        # creates the dropdown menu
        self.menubar.add_cascade(menu = self.filemenu, label ="File")
        self.menubar.add_cascade(menu = self.actionmenu, label ="Action")

        self.root.config(menu = self.menubar)

        self.label = tk.Label(self.root, text = "Your Message", font = ('Arial', 18))
        self.label.pack(padx = 10, pady = 10)

        self.textbox = tk.Text(self.root, height = 5, font = ('Arial', 16))

        # shows the button presses and passes it to
        self.textbox.bind("<KeyPress>", self.short_cut)
        self.textbox.pack(padx = 10, pady = 10)

        # we need to add a variable to check buttons to track
        self.check_button_state = tk.IntVar()   # be 1 when checked and 0 unchecked

        self.check = tk.Checkbutton(self.root, text = "Show Message box", font = ('Arial', 16),
                                    variable = self.check_button_state)
        self.check.pack(padx = 10, pady = 10)

        # pass show message as a command to attach actions to buttons
        self.button = tk.Button(self.root, text = "Show Message", font = ('Arial', 16),
                                command = self.show_message)
        self.button.pack(padx = 10, pady = 10)

        self.clearbtn = tk.Button(self.root, text = "Clear", font = ('Arial', 16),
                                  command = self.clear)
        self.clearbtn.pack(padx = 10, pady = 10)

        # when we click on the close button do something which is on_closing method
        self.root.protocol("WM_DELETE_WINDOW", self.on_closing)

        self.root.mainloop()


    def show_message(self):
        if self.check_button_state.get() == 0:
            # will print into the terminal from the start "1.0" to the end of all the text box
            print(self.textbox.get("1.0", tk.END))
        else:
            # will pop up in a window good for notification
            mbox.showinfo(title = "Message", message = self.textbox.get("1.0", tk.END))

    # will print the state and the key symbol the important parts for shortcuts
    def short_cut(self, event):
        #will print the state and the key symbol the important parts for shortcuts
        #print(event.keysym)
        #print(event.state)

        # press ctrl-enter to get state 12
        if event.state == 12 and event.keysym == "Return":
            self.show_message()

    def on_closing(self):
        if mbox.askyesno(title="Quit", message="Are you sure you want to quit?"):
            self.root.destroy()


    def clear(self):
        # clear all the text in the text box from beginning "1.0" to the end tk.END
        self.textbox.delete("1.0", tk.END)

if __name__ == "__main__":
    gui = MyGui()
