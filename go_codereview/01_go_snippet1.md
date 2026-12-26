# Path traversal in a Go file upload handler

## Problem Statement

The code is a small piece of a web server written in Go.

A web server works by waiting for requests. Each request is a message from a client (a browser, a mobile app, a script) asking the server to do something. When a request arrives, the server calls a function to handle it. That function is called a handler.

This handler receives a file upload. A file upload request contains two things:

1. The bytes (content) of the file.
2. A small header that records the filename the sender typed in, for example report.pdf.

The filename is just text sent by the client. Nobody checks whether it is a normal filename. A browser usually sends the name of a real file, but any client can send anything it wants, including names with slashes and dots inside them.

The handler's job is to take the uploaded content, place it into a temporary file on the server, and reply with a success message.

A few terminology present in the code:

- w is the object used to write the reply back to the client.
- r is the incoming request.
- err is an error value. Go functions that can fail return an error as an extra return value. If it is nil, nothing went wrong.
- defer schedules a function call to run later, when the current function ends. For example, defer file.Close() means "when this function is finished, close the file, even if the function exits early".
- /tmp is the folder Linux systems use for temporary files.
- A path is the address of a file on disk, like /tmp/notes.txt. The symbol .. means "go up one folder". So /tmp/../etc means the same as /etc.

---

## The code

Here is the code snippet:

~~~go
   1  func uploadFile(w http.ResponseWriter, r *http.Request) {
   2      file, header, err := r.FormFile("file")
   3      if err != nil {
   4          fmt.Println("Error Retrieving the File")
   5          return
   6      }
   7      defer file.Close()
   8      tempFile, err := ioutil.TempFile("/tmp", header.Filename)
   9      if err != nil {
  10          fmt.Println(err)
  11          return
  12      }
  13      fileBytes, err := ioutil.ReadAll(file)
  14      if err != nil {
  15          fmt.Println(err)
  16          return
  17      }
  18      tempFile.Write(fileBytes)
  19      defer tempFile.Close()
  20      fmt.Fprintf(w, "Successfully Uploaded File\n")
  21  }
~~~

### Lines 1 to 2: receiving the upload

Line 1: func uploadFile(w http.ResponseWriter, r *http.Request) {

This defines the handler function. When the server gets a matching request, this function runs. w is what the response is written into. r is the request that arrived.

Line 2: file, header, err := r.FormFile("file")

Ask the request for the uploaded file whose form field is named "file". Three values come back:

- file: a handle you can read the uploaded content from.
- header: information about the upload. header.Filename is the filename sent by the client.
- err: an error, if the request had no file or was not a valid upload.

Nothing in this line checks header.Filename. Whatever string the client put there is now the value the rest of the function uses.

### Lines 3 to 6: no file, stop here

Lines 3 to 6:

~~~go
  if err != nil {
      fmt.Println("Error Retrieving the File")
      return
  }
~~~

If something went wrong while retrieving the upload, print a message on the server's console with fmt.Println and return. Returning exits the function, so nothing else in the handler runs. The client receives no explanation about what went wrong.

### Line 7: clean up the uploaded file later

Line 7: defer file.Close()

Tell Go: when this function ends, call file.Close() to release the uploaded file handle. The call is written at the top of the function but is executed at the bottom, after everything else.

### Line 8: creating the temporary file

Line 8: tempFile, err := ioutil.TempFile("/tmp", header.Filename)

This creates a new temporary file. The function ioutil.TempFile takes two arguments:

1. The folder where the file should go, here "/tmp".
2. A name pattern, here header.Filename.

It returns a handle to the new file (tempFile) and an error value (err).

The second argument is not used as a plain filename. Go treats it as a pattern: it builds a path by joining the folder and the pattern, adds a random number to the end, and then creates the file at that path. If the pattern contains a *, the random number is placed at the position of that symbol instead.

The important part is that the pattern is turned into a path. Characters like / and .. have special meanings inside paths, and the pattern comes straight from the client, so those characters keep their special meaning here.

### Lines 9 to 12: temp file creation failed

Lines 9 to 12:

~~~go
  if err != nil {
      fmt.Println(err)
      return
  }
~~~

If the temporary file could not be created, print the error on the server and stop.

### Line 13: reading the uploaded content into memory

Line 13: fileBytes, err := ioutil.ReadAll(file)

Read the entire uploaded file into memory as one block of bytes. The result is stored in fileBytes. There is no size limit here, so a very large upload will be read into memory in full.

### Lines 14 to 17: read failed

Lines 14 to 17:

~~~go
  if err != nil {
      fmt.Println(err)
      return
  }
~~~

If reading the upload failed, print the error and stop. The temporary file created on line 8 is already on disk and is not deleted.

### Line 18: writing the uploaded content

Line 18: tempFile.Write(fileBytes)

Write the uploaded bytes into the temporary file. The content being written is exactly what the client sent.

### Line 19: closing the temporary file later

Line 19: defer tempFile.Close()

When the function ends, close the temporary file.

### Lines 20 and 21: replying and finishing

Line 20: fmt.Fprintf(w, "Successfully Uploaded File\n")

Write the text "Successfully Uploaded File" into the response, so the client sees it.

Line 21: } closes the function. All the deferred calls run now.

---

## The vulnerability

The problem is on line 8, and it comes from combining two facts about the code.

1. The client chooses header.Filename. It is plain text from the request, and it is never validated.
2. Line 8 uses that text to build a filesystem path. Go joins /tmp and the pattern into one path and creates a file at the result.

A path is not just a label. It is an instruction about which folder to open. If a path contains .., the system moves up one folder. If the path is /tmp/../etc, the .. cancels tmp and the result is /etc. Programs do not care whether ../ was typed by a person or sent by a client. It is all just path text.

So a client can send a filename containing ../ and change where the file is created. The file can be created outside /tmp, in any folder the server process is allowed to write to. The content of that file is also chosen by the client, through line 18.

This type of bug is called path traversal. The code trusts the client's filename as if it were safe path data, and that lets the client walk out of the folder the programmer intended.

Some limits on what the attacker can do:

- Go adds random digits to the generated name, so the attacker cannot choose the exact final filename. They can choose the folder and the first part of the name.
- The file is created with permission mode 0600 (only the server's user can read or write it) and with the "fail if it already exists" rule, so an existing file cannot be overwritten. The attacker can create new files, not replace existing ones.

That is still serious. Creating a new file in the right place can be enough to get code run on the machine, as the example below shows.

---

## A walkthrough with an example

Imagine the attacker sends an upload with these details:

- Filename sent by the client: ../../etc/cron.d/backup
- File content: a line that tells the system to run a command every minute

/etc/cron.d is a system folder that the scheduler checks for jobs to run automatically. Any file placed there that is formatted correctly becomes a scheduled job.

Here is what happens step by step:

1. Line 2. The request is read. header.Filename becomes ../../etc/cron.d/backup. It is just a string at this point.
2. Line 8. Go builds the path from the folder and the pattern:
   /tmp + / + ../../etc/cron.d/backup + random digits
   which gives /tmp/../../etc/cron.d/backup403928171.
3. Go simplifies the path. Start in /tmp, go up one level to /, go up again, which is still / because nothing is above the root, then enter etc/cron.d and create the file backup403928171 there. The final path is /etc/cron.d/backup403928171.
4. Line 13 and line 18. The attacker's content is written into that file.
5. The system's scheduler sees the new file in /etc/cron.d and runs the job whenever the schedule says to.

The attacker started with permission to upload a file to a web page and ended up placing a file in a system folder with content that gets executed. The file landed there only because line 8 treated the client's filename as path data.

For comparison, a normal upload with filename photo.jpg produces /tmp/photo.jpg403928171. Same code, same line, only the client-chosen name changed.

---

## The fix

The fix is to stop using the client's filename as part of a path. The temporary file only needs a name prefix chosen by the programmer. Go already generates the unique part.

Before:

~~~go
  tempFile, err := ioutil.TempFile("/tmp", header.Filename)
~~~

After:

~~~go
  tempFile, err := os.CreateTemp("", "upload-*")
~~~

Why this works, step by step:

- os.CreateTemp is the current version of ioutil.TempFile. The older name still works but is no longer recommended.
- The first argument is the folder. An empty string means "use the system temporary folder", which is /tmp on Linux.
- The second argument is "upload-*". The * is replaced by a random number, so the resulting filename looks like upload-44719288 inside the temporary folder.
- header.Filename is not used anywhere. Nothing the client sends reaches the path, so there is nothing to inject .. into. The file is always created inside the temporary folder.

If you want to keep the original file extension, for example so that a .jpg remains a .jpg, take only the extension and make sure all folder parts are removed first:

~~~go
  ext := filepath.Ext(filepath.Base(header.Filename))
  tempFile, err := os.CreateTemp("", "upload-*"+ext)
~~~

- filepath.Base keeps only the last piece of a path. ../../etc/passwd becomes passwd, so slashes and .. are gone.
- filepath.Ext returns only the extension, like .jpg.
- The prefix is still chosen by the code, and the folder is still the temporary folder.

---

This vulnerability was addressed in Go 1.17 and has already been fixed in recent versions, but this scenario is still a good case study to practice this kind of code review. The same pattern appears in other languages and frameworks, and reading for "client-controlled text flowing into a path" is a skill that carries over everywhere.
