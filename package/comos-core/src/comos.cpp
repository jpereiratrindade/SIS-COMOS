// SPDX-License-Identifier: GPL-3.0-only
#include <cerrno>
#include <cmath>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <algorithm>
#include <fcntl.h>
#include <sched.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
namespace fs=std::filesystem;
struct Fd { int n; explicit Fd(int v):n(v){if(n<0) throw std::runtime_error(std::strerror(errno));} ~Fd(){close(n);} Fd(const Fd&)=delete; };
void check(bool ok,const char* msg){if(!ok) throw std::runtime_error(msg);}
std::string line(const fs::path& p){std::ifstream f(p);std::string s;std::getline(f,s);return s;}
std::string json(const std::string& s){std::ostringstream o;o<<'"';for(unsigned char c:s){if(c=='"'||c=='\\')o<<'\\'<<char(c);else if(c<32||c>=127)o<<"\\u00"<<std::hex<<std::setw(2)<<std::setfill('0')<<unsigned(c);else o<<char(c);}o<<'"';return o.str();}
int inventory(){
    struct utsname u{};check(uname(&u)==0,"uname failed");
    std::cout<<"{\"schema\":1,\"arch\":"<<json(u.machine)<<",\"kernel\":"<<json(u.release)<<",\"cpu_online\":"<<sysconf(_SC_NPROCESSORS_ONLN)<<",\"ram_pages\":"<<sysconf(_SC_PHYS_PAGES)<<",\"page_bytes\":"<<sysconf(_SC_PAGESIZE)<<",\"gpu_devices\":[";
    std::error_code ec;std::vector<fs::path> paths;fs::directory_iterator it("/sys/bus/pci/devices",ec),end;
    for(;!ec&&it!=end;it.increment(ec))paths.push_back(it->path());
    std::sort(paths.begin(),paths.end());bool first=true;
    for(const auto& p:paths){auto cls=line(p/"class");if(cls.rfind("0x03",0)!=0 && cls.rfind("0x12",0)!=0)continue;std::error_code de;auto driver=fs::read_symlink(p/"driver",de);if(!first)std::cout<<',';first=false;
        std::cout<<"{\"pci\":"<<json(p.filename().string())<<",\"class\":"<<json(cls)<<",\"vendor\":"<<json(line(p/"vendor"))<<",\"device\":"<<json(line(p/"device"))<<",\"driver\":"<<json(de?"":driver.filename().string())<<",\"runtime_validated\":false}";}
    std::cout<<"],\"pci_scan_complete\":"<<(ec?"false":"true")<<"}\n";return 0;
}
struct State{unsigned long long step=0;double w=0,b=0;};
State load(int dir){int fd=openat(dir,"checkpoint",O_RDONLY|O_NOFOLLOW|O_NONBLOCK);if(fd<0&&errno==ENOENT)return {};Fd f(fd);struct stat st{};check(fstat(f.n,&st)==0&&S_ISREG(st.st_mode)&&st.st_size>0&&st.st_size<=256,"invalid checkpoint file");char buf[257]{};size_t used=0;while(used<sizeof(buf)-1){ssize_t n=read(f.n,buf+used,sizeof(buf)-1-used);if(n<0&&errno==EINTR)continue;check(n>=0,"checkpoint read failed");if(n==0)break;used+=size_t(n);}std::istringstream in(std::string(buf,used));std::string magic,extra;State s;check(bool(in>>magic>>s.step>>s.w>>s.b)&&magic=="COMOS_LINEAR_V1"&&!(in>>extra)&&s.step<=1000000&&std::isfinite(s.w)&&std::isfinite(s.b)&&std::abs(s.w)<=10&&std::abs(s.b)<=10,"invalid checkpoint contents");return s;}
void save(int dir,const State& s){std::ostringstream o;o<<"COMOS_LINEAR_V1 "<<s.step<<' '<<std::setprecision(17)<<s.w<<' '<<s.b<<'\n';auto text=o.str();unsigned long long nonce=0;check(getrandom(&nonce,sizeof(nonce),0)==sizeof(nonce),"random failed");const auto name=".checkpoint."+std::to_string(getpid())+"."+std::to_string(nonce);Fd f(openat(dir,name.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600));try{size_t done=0;while(done<text.size()){auto n=write(f.n,text.data()+done,text.size()-done);if(n<0&&errno==EINTR)continue;check(n>0,"write failed");done+=size_t(n);}check(fsync(f.n)==0,"checkpoint fsync failed");check(renameat(dir,name.c_str(),dir,"checkpoint")==0,"checkpoint rename failed");check(fsync(dir)==0,"directory fsync failed; commit durability uncertain");}catch(...){unlinkat(dir,name.c_str(),0);throw;}}
int train(const char* path,const std::string& count){check(!count.empty()&&count.size()<=7&&count.find_first_not_of("0123456789")==std::string::npos,"steps must be integer");auto n=std::stoull(count);check(n>0&&n<=1000000,"steps out of range");Fd dir(open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW));Fd lock(openat(dir.n,".lock",O_RDWR|O_CREAT|O_NOFOLLOW|O_NONBLOCK,0600));struct stat st{};check(fstat(lock.n,&st)==0&&S_ISREG(st.st_mode),"invalid lock");check(flock(lock.n,LOCK_EX|LOCK_NB)==0,"job locked");auto s=load(dir.n);check(n<=1000000-s.step,"total steps exceed limit");for(unsigned long long k=0;k<n;++k){double dw=0,db=0;for(int x=-2;x<=2;++x){double e=s.w*x+s.b-(2*x+1);dw+=2*e*x/5;db+=2*e/5;}s.w-=0.1*dw;s.b-=0.1*db;++s.step;}save(dir.n,s);double loss=0;for(int x=-2;x<=2;++x){double e=s.w*x+s.b-(2*x+1);loss+=e*e/5;}std::cout<<std::setprecision(17)<<"{\"schema\":1,\"step\":"<<s.step<<",\"w\":"<<s.w<<",\"b\":"<<s.b<<",\"loss\":"<<loss<<"}\n";return 0;}
int probe(){
    char old[256]{};check(gethostname(old,sizeof(old)-1)==0,"gethostname failed");
    if(unshare(CLONE_NEWNS|CLONE_NEWUTS|CLONE_NEWPID)<0){int e=errno;std::cerr<<"namespace unshare: "<<std::strerror(e)<<'\n';return e==EPERM||e==ENOSYS||e==EINVAL?77:1;}
    check(mount(nullptr,"/",nullptr,MS_REC|MS_PRIVATE,nullptr)==0,"mount propagation failed");
    char path[]="/tmp/comos-ns-XXXXXX";check(mkdtemp(path)!=nullptr,"mkdtemp failed");
    pid_t pid=fork();check(pid>=0,"fork failed");if(pid==0){if(getpid()!=1||sethostname("comos-probe",11)!=0||mount("tmpfs",path,"tmpfs",MS_NOSUID|MS_NODEV|MS_NOEXEC,"size=1m")!=0)_exit(1);auto marker=fs::path(path)/"marker";{std::ofstream f(marker);f<<"private\n";if(!f)_exit(1);}char name[256]{};if(gethostname(name,sizeof(name)-1)!=0||std::string(name)!="comos-probe"||!fs::exists(marker))_exit(1);_exit(0);}
    int status=0;while(waitpid(pid,&status,0)<0){if(errno==EINTR)continue;throw std::runtime_error("waitpid failed");}
    // Parent and child share the newly created mount/UTS namespaces; prove
    // child PID is 1 and tmpfs was mounted; the launcher checks outer host isolation.
    bool ok=WIFEXITED(status)&&WEXITSTATUS(status)==0&&fs::exists(fs::path(path)/"marker");
    if(umount(path)!=0)ok=false;
    if(rmdir(path)!=0)ok=false;
    check(ok,"namespace child failed");std::cout<<"{\"mount\":true,\"uts\":true,\"pid\":true,\"pid_child\":1}\n";return 0;
}
int main(int argc,char** argv){try{if(argc==2&&std::string(argv[1])=="inventory")return inventory();if(argc==2&&std::string(argv[1])=="namespace-probe")return probe();if(argc==4&&std::string(argv[1])=="train")return train(argv[2],argv[3]);std::cerr<<"usage: comos-core inventory | namespace-probe | train DIR STEPS\n";return 2;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
