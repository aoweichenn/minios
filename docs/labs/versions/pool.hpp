extern "C" void book_probe() {
    char path[]="/cow/a";
    for(usize i=0;i<15;++i) {
        path[5]='a'+i;
        auto *f=must(path);
        fill(f,16);
        close(f);
    }
    auto *last=must("/cow/p");
    fill(last,15);
    audit("ready");
    memset(out,'Z',2*P);
    last->offset=0;
    auto first=write(last,out,2*P);
    audit("prefix");
    auto second=write(last,out+P,P);
    audit("zero");
    auto left=byte(last,0);
    auto right=byte(last,P);
    last->offset=P;
    auto third=write(last,out+P,P);
    audit("retry");
    kprintf("[version] counts=%ld/%ld/%ld middle=%c%c final=%c%c\n",
            first,second,third,left,right,byte(last,0),byte(last,P));
    close(last);
}
