/*  warc_f.cpp - WARC (Web ARChive) file content dumper

    Copyright (C) 2026 Kaido Orav

    LICENSE

    This program is free software; you can redistribute it and/or
    modify it under the terms of the GNU General Public License as
    published by the Free Software Foundation; either version 2 of
    the License, or (at your option) any later version.

    This program is distributed in the hope that it will be useful, but
    WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
    General Public License for more details at
    Visit <http://www.gnu.org/copyleft/gpl.html>.
*/

#include <stdio.h>
#include <stdlib.h>
#include <string>
#include <algorithm>
// v0.2z
namespace warcfile {

static const char CR=0x0d;
static const char LF=0x0a;

enum EnumLineTypes {
    LTYPE_NONE,LTYPE_LF,LTYPE_CRLF
};

enum WarcFields{
    WARC_TYPE,
    WARC_RECORD_ID,
    WARC_DATE,
    CONTENT_LENGTH,
    CONTENT_TYPE,
    WARC_CONCURRENT_TO,
    WARC_BLOCK_DIGEST,
    WARC_PAYLOAD_DIGEST,
    WARC_IP_ADDRESS,
    WARC_REFERS_TO,
    WARC_RESERVED1,
    WARC_REFERS_TO_TARGET_URI,
    WARC_REFERS_TO_DATE,
    WARC_RESERVED2,
    WARC_TARGET_URI,
    WARC_TRUNCATED,
    WARC_WARCINFO_ID,
    WARC_FILENAME,
    WARC_PROFILE,
    WARC_IDENTIFIED_PAYLOAD_TYPE,
    WARC_SEGMENT_ORIGIN_ID,
    WARC_SEGMENT_NUMBER,
    WARC_SEGMENT_TOTAL_LENGTH,
    WARC_PROTOCOL,      // proposed ?
    WARC_CIPHER_SUITE,  // proposed ?
    WARC_PAGE_ID,       // proposed ?
    WARC_JSON_METADATA,  // proposed ?
    WARC_RESOURCE_TYPE,   // proposed ?
    WARC_SCOOP_EXCHANGE_ID, // Scoop
    WARC_SCOOP_EXCHANGE_DESCRIPTION // Scoop
};

struct field {
    int id;
    std::string value;
};

static const std::vector<field> WARC_FIELDS={
    {WARC_TYPE , "WARC-Type"},
    {WARC_RECORD_ID , "WARC-Record-ID"},
    {WARC_DATE , "WARC-Date"},
    {CONTENT_LENGTH , "Content-Length"},
    {CONTENT_TYPE , "Content-Type"},
    {WARC_CONCURRENT_TO , "WARC-Concurrent-To"},
    {WARC_BLOCK_DIGEST , "WARC-Block-Digest"},
    {WARC_PAYLOAD_DIGEST , "WARC-Payload-Digest"},
    {WARC_IP_ADDRESS , "WARC-IP-Address"},
    {WARC_REFERS_TO , "WARC-Refers-To"},
    {WARC_RESERVED1 , "WARC_RESERVED1"},
    {WARC_REFERS_TO_TARGET_URI , "WARC-Refers-To-Target-URI"},
    {WARC_REFERS_TO_DATE , "WARC-Refers-To-Date"},
    {WARC_RESERVED2 , "WARC_RESERVED2"},
    {WARC_TARGET_URI , "WARC-Target-URI"},
    {WARC_TRUNCATED , "WARC-Truncated"},
    {WARC_WARCINFO_ID , "WARC-Warcinfo-ID"},
    {WARC_FILENAME , "WARC-Filename"},
    {WARC_PROFILE , "WARC-Profile"},
    {WARC_IDENTIFIED_PAYLOAD_TYPE , "WARC-Identified-Payload-Type"},
    {WARC_SEGMENT_ORIGIN_ID , "WARC-Segment-Origin-ID"},
    {WARC_SEGMENT_NUMBER , "WARC-Segment-Number"},
    {WARC_SEGMENT_TOTAL_LENGTH , "WARC-Segment-Total-Length"},
    // Seems to be proposed fields, still used everywhere
    {WARC_PROTOCOL, "WARC-Protocol"},
    {WARC_CIPHER_SUITE, "WARC-Cipher-Suite"},
    {WARC_PAGE_ID, "WARC-Page-ID"},
    {WARC_JSON_METADATA, "WARC-JSON-Metadata"},
    {WARC_RESOURCE_TYPE, "WARC-Resource-Type"},
    // https://github.com/harvard-lil/scoop
    {WARC_SCOOP_EXCHANGE_ID, "Scoop-Exchange-ID"},
    {WARC_SCOOP_EXCHANGE_DESCRIPTION, "Scoop-Exchange-Description"},
    // Extend here if needed
};

int get_warc_field_id(std::string name) {
    for(unsigned int i=0; i < WARC_FIELDS.size(); i++) {
        if (WARC_FIELDS[i].value==name) return WARC_FIELDS[i].id;
    }
    return -1;
}
std::string get_warc_field_name(int id) {
    for(unsigned int i=0; i < WARC_FIELDS.size(); i++) {
        if (WARC_FIELDS[i].id==id) return WARC_FIELDS[i].value;
    }
    return "";
}

class Reader{
    private:
        std::string file_name;
        FILE *in;
        std::string line;
        EnumLineTypes linetype;
        std::string block;
        bool isEOF;
    public:
        explicit Reader(std::string filename): file_name(filename),isEOF(false) {
            in=fopen(file_name.c_str(),"rb");
            if (in==NULL) {
               printf("Input file not found.");
               exit(1);
            }
        };
        std::string const &ReadLine() {
            line="";
            linetype=LTYPE_NONE;
            int c=0;
            while ((c=getc(in))!=EOF) {
                line=line+char(c);
                if (c==CR) line.pop_back(),linetype=LTYPE_CRLF;
                else if (c==LF) {
                    if (linetype!=LTYPE_CRLF) linetype=LTYPE_LF;
                    line.pop_back();
                    break;
                }
            }
            isEOF=c==EOF;
            return line;
        }
        std::string const &ReadBlock(int size) {
            block="";
            block.resize(size);
            int len=fread(&block[0],1,size,in);
            if (len!=size) isEOF=true;
            block.resize(len);
            return block;
        }
        std::string const &LastLine() { return line;}
        EnumLineTypes const LineType() { return linetype;}
        bool End() { return isEOF; }
        void close() {fclose(in); }
        void seek(int len) {fseek(in, len, SEEK_CUR); }
};

class WarcField {
    public:
        std::string value;
        int id;
        WarcField() { };
};

class WarcRecord {
    public:
        std::string version;
        std::vector<WarcField> fields;
        std::string content;
        WarcRecord() { };
};
std::string SplitString(std::string linef, char spilt, int i) {
    auto p=std::find(linef.begin(), linef.end(), spilt);
    std::string fieldn1="";
    std::string fieldn2="";
    std::move(linef.begin(), p, std::back_inserter(fieldn1));
    p++; // ':'
    std::move(p, linef.end(), std::back_inserter(fieldn2));
    if (i==0) {
        return fieldn1;
    } else if (i==1) {
        return fieldn2;
    }else return "";
                    
}
std::string mimeToExt(std::string file) {
    std::string ext="";
    std::transform(file.begin(), file.end(), file.begin(), [](unsigned char c){ return std::tolower(c); });
    if (file=="jpeg") ext=".jpg";
    else if (file.substr(0,3)=="pdf") ext=".pdf";
    else if (file=="css" || file.substr(0,4)== "css;") ext=".css";
    else if (file.substr(0,4)=="html") ext=".html";
    else if (file=="gif") ext=".gif";
    else if (file.substr(0,4)=="webp") ext=".webp";
    else if (file=="woff2" || file=="font-woff2") ext=".woff2";
    else if (file.substr(0,3)=="zip") ext=".zip";
    else if (file.substr(0,10)== "javascript"|| file.substr(0,13)== "x-javascript") ext=".js";
    else if (file=="json" || file.substr(0,5)=="json;") ext=".json";
    else if (file=="mp4") ext=".mp4";
    else if (file=="mpeg") ext=".mpeg";
    else if (file=="mp2t") ext=".ts";
    else if (file=="bmp") ext=".bmp";
    else if (file=="webm") ext=".webm";
    else if (file=="png") ext=".png";
    else if (file=="svg+xml") ext=".svg";
    else if (file.substr(0,8)=="atom+xml") ext=".xml";
    else if (file.substr(0,7)=="rss+xml") ext=".xml";
    else if (file.substr(0,7)=="rdf+xml") ext=".xml";
    else if (file.substr(0,3)=="xml") ext=".xml";
    else if (file.substr(0,9)=="xhtml+xml") ext=".xml";
    else if (file.substr(0,12)=="octet-stream") ext=".bin";
    else if (file.substr(0,5)=="plain") ext=".txt";
    else if (file=="vnd.oasis.opendocument.presentation") ext=".zip"; //.odp
    else if (file=="vnd.oasis.opendocument.spreadsheet") ext=".zip"; //.ods
    else if (file=="vnd.oasis.opendocument.text") ext=".zip"; //.odt
    else if (file=="ogg") ext=".ogg";
    else if (file=="msword") ext=".doc";
    else if (file=="vnd.openxmlformats-officedocument.wordprocessingml.document") ext=".zip"; // docx
    else if (file=="vnd.ms-excel") ext=".xls";
    else if (file=="vnd.openxmlformats-officedocument.spreadsheetml.sheet") ext=".zip"; // docx
    else if (file=="epub+zip") ext=".zip"; //  
    else if (file=="vnd.ms-powerpoint") ext=".ppt"; //  
    else if (file=="vnd.openxmlformats-officedocument.presentationml.presentation") ext=".zip"; //  pptx
    
    
    return ext;
}

void writeContent(std::string filename,std::string content){
    FILE *out=fopen(filename.c_str(), "wb");
    fwrite(&content[0],1,content.size(),out);
    fclose(out);
}
int readContent(std::string filename,std::string &content, int len) {
    content.resize(len);
    FILE *in=fopen(filename.c_str(), "rb");
    int size=fread(&content[0],1,len,in);  
    fclose(in);
    return size;
}
std::string readFile(std::string filename) {
    std::string content="";
    FILE *in=fopen(filename.c_str(), "rb");
    if (in==NULL) {
        return "";
    }
    fseek(in, 0, SEEK_END);
    int len=ftell(in);
    fseeko(in, 0, SEEK_SET);
    content.resize(len);
    int size=fread(&content[0],1,len,in);  
    fclose(in);
    return content;
}

class WarcFile {
    private:
        Reader file;
        std::vector<WarcRecord> records;
    public:
        WarcFile(std::string filename) : file(filename) { };
        bool ReadRecord(bool doContent=true) {
            if (file.End()) {
                return false;
            }
            std::string line="";
            WarcRecord record;
            line=file.ReadLine();
            char lastc=line.back();
            if (!line.empty()) line.erase(std::prev(line.end()));
            if (line=="WARC/1." && (lastc=='0' || lastc=='1')){
                while (line=file.ReadLine(), line.size()>0 && file.End()==false) {
                    WarcField field;
                    auto p=std::find(line.begin(), line.end(), ':');
                    std::string fieldname;
                    std::move(line.begin(), p, std::back_inserter(fieldname));
                    int fieldID=get_warc_field_id(fieldname);
                    if (fieldID==-1) {
                       printf("Unexpected field %s\n", fieldname.c_str());
                       exit(1);
                    }
                    field.id=fieldID;
                    p++; // ':'
                    std::move(p, line.end(), std::back_inserter(field.value));
                    std::string field1=get_warc_field_name(field.id);
                    record.fields.push_back(field);
               }
            } else {
                return false;
            }
            int64_t contentSize=0;

            for(unsigned int j=0; j <record.fields.size(); j++) {
                if (record.fields[j].id==CONTENT_LENGTH) {
                    contentSize=std::stoll(record.fields[j].value);
                    break;
                }
            }
            // in list mode skip content reading and seek to next entry
            if (doContent==true) {
                std::string content=file.ReadBlock(contentSize);
                record.content=content;
                if (contentSize!=content.size()) {
                   printf("Content not same size %d %d\n", contentSize, content.size());
                }
            } else {
                file.seek(contentSize);
            }
            records.push_back(record);
            line=file.ReadLine();
            if (file.LineType()!=LTYPE_CRLF) printf("Line type wrong\n");
            line=file.ReadLine();
            if (file.LineType()!=LTYPE_CRLF) printf("Line type wrong\n");
            return true;
        }

        void EncodeWARC() {
            // content
            for(unsigned int i=0; i <records.size(); i++) {
                std::string content=records[i].content;
                if (content.size()>0) {
                   {
                        //split mode
                        auto p=std::find(content.begin(), content.end(), '\n');
                        std::string fieldname;
                        std::string contentfile;
                        std::move(content.begin(), p-1, std::back_inserter(fieldname));
                        if (fieldname.size()>1 && (fieldname.substr(0,12)=="HTTP/1.1 200")) {
                            auto p=std::find(content.begin(), content.end(), '\n');
                            std::string lflf="\r\n\r\n";
                            auto p1=std::search(content.begin(), content.end(), lflf.begin(), lflf.end());
                            fieldname="";
                            std::move(content.begin(), p1, std::back_inserter(fieldname));
                            std::string header=fieldname;
                            std::string del="\r\n";
                            auto pos = fieldname.find(del);
                            // Search for content type
                            std::string ext="";
                            while (1) {
                                std::string linef= fieldname.substr(0, pos);
                                std::string value;
                                auto p=std::find(linef.begin(), linef.end(), ':');
                                std::string fieldn="";
                                const std::string contenttype="content-type";
                                std::move(linef.begin(), p, std::back_inserter(fieldn));
                                std::transform(fieldn.begin(), fieldn.end(), fieldn.begin(), [](unsigned char c){ return std::tolower(c); });
                                int fieldID=fieldn==contenttype?1:0;
                                p++; // ':'
                                std::move(p, linef.end(), std::back_inserter(value));
                                if (fieldID>0) {
                                    std::string app=SplitString(value,'/',0);
                                    std::string file=SplitString(value,'/',1);
                                    ext=mimeToExt(file);
                                    break;
                                }
                                if (pos==std::string::npos) break;
                                fieldname.erase(0, pos + del.length());
                                pos=fieldname.find(del);
                            }
                            // content after header
                            p1++;p1++;p1++;p1++; // ':'
                            fieldname="";
                            std::move(p1, content.end(), std::back_inserter(fieldname));
                            if (fieldname.size()>4){
                                contentfile="c"+std::to_string(i)+ext;
                                writeContent(contentfile,fieldname);
                            }
                        } else  if (records[i].content.size()>0) {
                            int fid=-1;
                            int tid=-1;
                            std::string value="";
                            for(unsigned int j=0; j<records[i].fields.size(); j++) { 
                                if (fid==-1 && records[i].fields[j].id==WARC_TYPE && records[i].fields[j].value==" resource") {
                                    fid=records[i].fields[j].id; 
                                } if (tid==-1 && records[i].fields[j].id==CONTENT_TYPE) {
                                    tid=records[i].fields[j].id;
                                    value=records[i].fields[j].value;
                                }
                            }
                            std::string ext="";
                            if (value.size()>0) {
                                std::string app=SplitString(value,'/',0);
                                std::string file=SplitString(value,'/',1);
                                ext=mimeToExt(file);
                            }
                            contentfile=std::to_string(i)+ext;
                            if (ext!="") writeContent(contentfile,content);
                        }
                    }
                }
            }
            file.close();
            printf("Records: %d\n ",records.size());
        }
};
}

using namespace warcfile;

int main(int argc, char **argv) {
    if (argc<2) {
        printf("warc_f v0.2z (C) 2026 Kaido Orav \nUsage: warc_f input\n"), exit(1);
    }
    WarcFile file(argv[1]);

    while (file.ReadRecord());
    file.EncodeWARC();
    return 0;
}
