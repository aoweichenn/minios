extern "C" void book_probe() {
    auto *f=cold(8);
    const usize order[]={0,0,1,1,5,6,2,3,7,0};
    for(auto i:order) sample(f,i);
    close(f);
}
