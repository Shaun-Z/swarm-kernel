//! `growth_proxy <listen socket> <kernel socket> [<enum>|other_forms]`: the kernel as a later 0.4 kernel
//! would answer (`swarm_kernel_testkit::growth`), for the tests of clients in any language.
//! `<enum>` is the place of an enum whose values become unknown, such as `delivery_state`. With
//! `other_forms` the `data` of an error has the fields of its other forms too.

#[cfg(unix)]
fn main() -> std::io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (listen, kernel, unknown) = match args.as_slice() {
        [listen, kernel] => (listen, kernel, None),
        [listen, kernel, unknown] => (listen, kernel, Some(unknown.as_str())),
        _ => {
            return Err(std::io::Error::other(
                "usage: growth_proxy <listen socket> <kernel socket> [<enum>|other_forms]",
            ));
        }
    };
    let listener = std::os::unix::net::UnixListener::bind(listen)?;
    swarm_kernel_testkit::growth::serve(&listener, std::path::Path::new(kernel), unknown)
}

#[cfg(not(unix))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::other("only for Unix sockets so far"))
}
