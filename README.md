# Project Glass
Rocky Xiong, Yohannis Alem, Yasir Said, Tommy Fenske

## Snort Setup
Snort3 uses Lua files for configuration and to define rules. The files included with Snort are located in the /lua/ directory. Eventually, we want this directory to include of the the needed Lua files to run our project, and make it easy for the end-user to copy them to the right locations on their own system.

### snort.lua Configuration File
The most important of these files is the snort.lua configuration file. This file determines how the Intrusion Detection System operates. The user of our application needs to move the snort.lua file to `/usr/local/etc/snort/snort.lua`. This will need to be updated as we work on our project. For example, the "HOME_NET" should be changed to the address we want to protect.

### snort_defaults.lua
This is the other important Lua file, because it tells other files where certain directories are located. For example, it has relative paths for directories that hold other rules and lists. 
