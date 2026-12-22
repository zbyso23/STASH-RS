//! Bounded parallelism for work on independent frames and blobs. Order of the
//! results is that of the input; the first error wins.
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    sync::atomic::{AtomicUsize, Ordering},
};

/// Worker threads: at most the CPUs (and 8), and only as many as may each hold
/// `unit` bytes within `budget`.
pub(crate) fn threads(budget: usize, unit: usize) -> usize {
    if cfg!(not(unix)) {
        return 1; // no positional reads of a shared file
    }
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get()).min(8);
    cpus.min(budget / unit.max(1)).max(1)
}

/// `f` over `items` on up to `n` threads, each with its own `init` state.
pub(crate) fn map<T: Sync, R: Send, S>(items: &[T], n: usize, init: impl Fn() -> io::Result<S> + Sync, f: impl Fn(&mut S, &T) -> io::Result<R> + Sync) -> io::Result<Vec<R>> {
    let n = n.min(items.len());
    if n <= 1 {
        let mut s = init()?;
        return items.iter().map(|x| f(&mut s, x)).collect();
    }
    // small pieces taken in turn: frames and blobs differ in size
    let piece = (items.len() / (n * 8)).max(1);
    let next = AtomicUsize::new(0);
    let mut parts: Vec<(usize, Vec<R>)> = std::thread::scope(|sc| {
        let work = || -> io::Result<Vec<(usize, Vec<R>)>> {
            let mut s = init()?;
            let mut out = vec![];
            loop {
                let at = next.fetch_add(piece, Ordering::Relaxed);
                if at >= items.len() {
                    return Ok(out);
                }
                let part = &items[at..items.len().min(at + piece)];
                match part.iter().map(|x| f(&mut s, x)).collect::<io::Result<Vec<R>>>() {
                    Ok(v) => out.push((at, v)),
                    Err(e) => {
                        next.store(items.len(), Ordering::Relaxed);
                        return Err(e);
                    }
                }
            }
        };
        let hs: Vec<_> = (1..n).map(|_| sc.spawn(work)).collect();
        let mut all = work();
        for h in hs {
            let r = h.join().unwrap_or_else(|p| std::panic::resume_unwind(p));
            all = match (all, r) {
                (Ok(mut a), Ok(b)) => { a.extend(b); Ok(a) }
                (Err(e), _) | (_, Err(e)) => Err(e),
            };
        }
        all
    })?;
    parts.sort_by_key(|p| p.0);
    Ok(parts.into_iter().flat_map(|p| p.1).collect())
}

/// A reader of a shared file with its own position.
pub(crate) struct At<'a> {
    f: &'a File,
    pos: u64,
}
impl<'a> At<'a> {
    pub(crate) fn new(f: &'a File) -> Self {
        Self { f, pos: 0 }
    }
}
impl Read for At<'_> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        #[cfg(unix)]
        let n = std::os::unix::fs::FileExt::read_at(self.f, b, self.pos)?;
        #[cfg(not(unix))]
        let n = {
            let mut f = self.f;
            f.seek(SeekFrom::Start(self.pos))?;
            f.read(b)?
        };
        self.pos += n as u64;
        Ok(n)
    }
}
impl Seek for At<'_> {
    fn seek(&mut self, s: SeekFrom) -> io::Result<u64> {
        self.pos = match s {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(n) => self.pos.checked_add_signed(n),
            SeekFrom::End(n) => self.f.metadata()?.len().checked_add_signed(n),
        }
        .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keeps_order_and_reports_errors() {
        let v: Vec<u32> = (0..1000).collect();
        for n in [1, 2, 7] {
            assert_eq!(map(&v, n, || Ok(1), |s, x| Ok(x + *s)).unwrap(), (1..1001).collect::<Vec<_>>());
            assert!(map(&v, n, || Ok(()), |_, x| if *x == 777 { Err(io::Error::other("x")) } else { Ok(()) }).is_err());
            assert!(map(&v, n, || Err::<(), _>(io::Error::other("init")), |_, _| Ok(())).is_err());
        }
        assert!(map(&[] as &[u8], 4, || Ok(()), |_, _| Ok(())).unwrap().is_empty());
        assert_eq!(threads(0, 0), 1);
        assert_eq!(threads(10, 100), 1);
    }
}
