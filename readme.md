Program for manipulating WARC [(Web ARChive)](https://en.wikipedia.org/wiki/WARC_(file_format)) files.
The tool offers content dumping.

This is intended to be used with: https://github.com/kaitz/zpaqf/releases/tag/7.15.11fdev

Expected header for WARC file is: WARC/1.0 or WARC/1.1

# Usage
warc_f input

      Works in split/dump mode. Read the WARC headers. 
      The WARC header content is ignored.
      File is written only when WARC CONTENT_LENGTH present and filled value is larger than 4.

      If the content has an HTTP header then split it into two files.
      File names have prefix h - header (skipped), c - content.
      Based on the type of content, some c files have well-known extensions.
  
# Memory usage
  * size of the file

