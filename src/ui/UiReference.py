import tkinter as tk
from tkinter import ttk

# Crekating a window
if __name__ == '__main__':
    # Create the UI
    root = tk.Tk()

    # (x, y) window size
    root.geometry("800x800")

    # Create a title
    root.title("Tkinter gui")

    #creating text
    # font is a tuple
    label = tk.Label(root, text="Hello World", font =('Arial', 18))

    # position of the option pack with padx and pady
    label.pack(padx = 20, pady = 20)


    # text box will fill the rest of the screen if height and width not set
    textbox = tk.Text(root, font =('Arial', 12), height = 5, width = 50)
    textbox.pack()

    # an entry is a single line text box or a small text box for
    MyEntry = tk.Entry(root)
    MyEntry.pack()

    #button to interact with clicks
    button = tk.Button(root, text = "Click me", font =('Arial', 12))
    button.pack(padx = 20, pady = 20)

    #Grid
    button_frame = tk.Frame(root)
    button_frame.columnconfigure(0, weight = 1)
    button_frame.columnconfigure(1, weight = 1)
    button_frame.columnconfigure(2, weight = 1)

    btn1 = tk.Button(button_frame, text = "1", font =('Arial', 18))

    # sticky will attach in a direction either left or right being W and E respectively and
    # stretch the box so that it touches the closest object to the left or right
    # there is also up and down, up left, up right, ect.
    btn1.grid(row = 0, column = 0, sticky = tk.W + tk.E)

    btn2 = tk.Button(button_frame, text="2", font=('Arial', 18))
    btn2.grid(row=0, column=1, sticky=tk.W + tk.E)

    btn3 = tk.Button(button_frame, text="3", font=('Arial', 18))
    btn3.grid(row=0, column=2, sticky=tk.W +tk.E)

    btn4 = tk.Button(button_frame, text="4", font=('Arial', 18))
    btn4.grid(row=1, column=0, sticky=tk.W + tk.E)

    btn5 = tk.Button(button_frame, text="5", font=('Arial', 18))
    btn5.grid(row=1, column=1, sticky=tk.W + tk.E)

    btn6 = tk.Button(button_frame, text="6", font=('Arial', 18))
    btn6.grid(row=1, column=2, sticky=tk.W + tk.E)

    button_frame.pack(fill = 'x')

    # will place anything where x and y are, ontop of them too good for notification.
    another_button = tk.Button(root, text = 'test', font =('Arial', 12))
    another_button.place(x = 200, y = 200, height =100, width = 100)

    # 1. Create a container frame for layout management
    frame = ttk.Frame(root)
    frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

    # 2. Create the Scrollbar
    scrollbar = ttk.Scrollbar(frame, orient=tk.VERTICAL)
    scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

    # 3. Create the Listbox and link its vertical command to the scrollbar
    listbox = tk.Listbox(frame, yscrollcommand=scrollbar.set)
    listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

    # 4. Link the scrollbar's action to the Listbox's vertical view
    scrollbar.config(command=listbox.yview)

    # Populate the listbox
    for i in range(100):
        listbox.insert(tk.END, f"Item number {i}")
    """Horizontal scrollbar"""

    # Horizontal Scroll example
    # 1. Create a container frame
    Hframe = ttk.Frame(root)
    Hframe.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

    # 2. Create the Horizontal Scrollbar at the bottom
    Hscrollbar = ttk.Scrollbar(Hframe, orient=tk.HORIZONTAL)
    Hscrollbar.pack(side=tk.BOTTOM, fill=tk.X)

    # 3. Create the Listbox and link its horizontal command to the scrollbar
    # Note: set 'fill=tk.BOTH' and 'expand=True' so the listbox stretches to use the frame space
    Hlistbox = tk.Listbox(Hframe, xscrollcommand=Hscrollbar.set)
    Hlistbox.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

    # 4. Link the scrollbar's action to the Listbox's horizontal view
    Hscrollbar.config(command=Hlistbox.xview)

    # Populate with very wide items to force horizontal scrolling
    for i in range(5):
        Hlistbox.insert(tk.END,
                        f"Item {i}: This is an incredibly long line of text designed to test the horizontal scrollbar functionality.")


    # run the UI
    root.mainloop()
