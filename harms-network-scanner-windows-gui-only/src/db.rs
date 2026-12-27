//! A small safe layer over the SQLite that is part of Windows (`winsqlite3.dll`), or the system's own
//! copy on Linux. Only this file touches its C interface.
//!
//! Values always travel as bound parameters, never inside the SQL text.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::marker::PhantomData;
use std::path::Path;
use std::ptr::null_mut;

use crate::{Error, Result};

type Db = *mut c_void;
type Stmt = *mut c_void;

#[cfg_attr(windows, link(name = "winsqlite3", kind = "raw-dylib"))]
#[cfg_attr(not(windows), link(name = "sqlite3"))]
unsafe extern "system" {
    fn sqlite3_open_v2(file: *const c_char, db: *mut Db, flags: c_int, vfs: *const c_char) -> c_int;
    fn sqlite3_close_v2(db: Db) -> c_int;
    fn sqlite3_busy_timeout(db: Db, ms: c_int) -> c_int;
    fn sqlite3_errmsg(db: Db) -> *const c_char;
    fn sqlite3_exec(db: Db, sql: *const c_char, call: *const c_void, data: *mut c_void, e: *mut *mut c_char) -> c_int;
    fn sqlite3_prepare_v2(db: Db, sql: *const c_char, len: c_int, stmt: *mut Stmt, tail: *mut *const c_char) -> c_int;
    fn sqlite3_finalize(stmt: Stmt) -> c_int;
    fn sqlite3_step(stmt: Stmt) -> c_int;
    fn sqlite3_reset(stmt: Stmt) -> c_int;
    fn sqlite3_bind_parameter_count(stmt: Stmt) -> c_int;
    fn sqlite3_bind_null(stmt: Stmt, at: c_int) -> c_int;
    fn sqlite3_bind_int64(stmt: Stmt, at: c_int, value: i64) -> c_int;
    fn sqlite3_bind_double(stmt: Stmt, at: c_int, value: f64) -> c_int;
    fn sqlite3_bind_text(stmt: Stmt, at: c_int, text: *const c_char, len: c_int, lifetime: isize) -> c_int;
    fn sqlite3_column_count(stmt: Stmt) -> c_int;
    fn sqlite3_column_type(stmt: Stmt, at: c_int) -> c_int;
    fn sqlite3_column_int64(stmt: Stmt, at: c_int) -> i64;
    fn sqlite3_column_double(stmt: Stmt, at: c_int) -> f64;
    fn sqlite3_column_text(stmt: Stmt, at: c_int) -> *const u8;
    fn sqlite3_column_bytes(stmt: Stmt, at: c_int) -> c_int;
    fn sqlite3_changes(db: Db) -> c_int;
    fn sqlite3_last_insert_rowid(db: Db) -> i64;
}

const OK: c_int = 0;
const ROW: c_int = 100;
const DONE: c_int = 101;
const NULL_TYPE: c_int = 5;
const READ_WRITE_CREATE: c_int = 0x2 | 0x4;
const FULL_MUTEX: c_int = 0x1_0000;
/// Tells SQLite to make its own copy of the text.
const COPY: isize = -1;

pub enum Value<'a> {
    Null,
    Whole(i64),
    Real(f64),
    Text(&'a str),
}

impl From<i64> for Value<'_> {
    fn from(value: i64) -> Self {
        Self::Whole(value)
    }
}

impl From<u32> for Value<'_> {
    fn from(value: u32) -> Self {
        Self::Whole(value.into())
    }
}

impl From<u16> for Value<'_> {
    fn from(value: u16) -> Self {
        Self::Whole(value.into())
    }
}

impl From<bool> for Value<'_> {
    fn from(value: bool) -> Self {
        Self::Whole(value.into())
    }
}

impl From<f64> for Value<'_> {
    fn from(value: f64) -> Self {
        Self::Real(value)
    }
}

impl<'a> From<&'a str> for Value<'a> {
    fn from(value: &'a str) -> Self {
        Self::Text(value)
    }
}

impl<'a> From<&'a String> for Value<'a> {
    fn from(value: &'a String) -> Self {
        Self::Text(value)
    }
}

impl<'a, T: Into<Value<'a>>> From<Option<T>> for Value<'a> {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::Null, Into::into)
    }
}

/// `values![1, "text", None::<i64>]`
macro_rules! values {
    ($($value:expr),* $(,)?) => { &[$($crate::db::Value::from($value)),*] };
}
pub(crate) use values;

pub struct Connection {
    raw: Db,
}

// SAFETY: the connection is opened with SQLite's full mutex, so it may move between threads.
unsafe impl Send for Connection {}

impl Drop for Connection {
    fn drop(&mut self) {
        // SAFETY: opened by `open` and closed once. Statements borrow the connection, so none is left.
        unsafe { sqlite3_close_v2(self.raw) };
    }
}

fn c_text(text: &str) -> Result<CString> {
    CString::new(text).map_err(|_| Error::Database("a zero byte inside text".into()))
}

impl Connection {
    /// `:memory:` keeps everything in memory.
    pub fn open(path: &Path) -> Result<Self> {
        let path = path.to_str().ok_or_else(|| Error::Database("the folder name is not valid text".into()))?;
        let path = c_text(path)?;
        let mut raw = null_mut();
        // SAFETY: the path ends with a zero and outlives the call. SQLite hands out a handle even on
        // failure, so it goes into its owner first.
        unsafe {
            let code = sqlite3_open_v2(path.as_ptr(), &mut raw, READ_WRITE_CREATE | FULL_MUTEX, std::ptr::null());
            if raw.is_null() {
                return Err(Error::Database("out of memory".into()));
            }
            let connection = Self { raw };
            connection.check(code)?;
            connection.check(sqlite3_busy_timeout(raw, 10_000))?;
            Ok(connection)
        }
    }

    fn problem(&self) -> Error {
        // SAFETY: the message ends with a zero and stays valid until the next call on this connection.
        let text = unsafe { CStr::from_ptr(sqlite3_errmsg(self.raw)) };
        Error::Database(text.to_string_lossy().into_owned())
    }

    fn check(&self, code: c_int) -> Result<()> {
        if code == OK { Ok(()) } else { Err(self.problem()) }
    }

    /// Several statements without values or results.
    pub fn batch(&self, sql: &str) -> Result<()> {
        let sql = c_text(sql)?;
        // SAFETY: the text ends with a zero and outlives the call; the unused callbacks may be null.
        self.check(unsafe { sqlite3_exec(self.raw, sql.as_ptr(), std::ptr::null(), null_mut(), null_mut()) })
    }

    pub fn prepare(&self, sql: &str) -> Result<Statement<'_>> {
        let text = c_text(sql)?;
        let mut raw = null_mut();
        // SAFETY: the text ends with a zero and outlives the call.
        self.check(unsafe { sqlite3_prepare_v2(self.raw, text.as_ptr(), -1, &mut raw, null_mut()) })?;
        Ok(Statement { connection: self, raw })
    }

    /// Returns how many rows changed.
    pub fn run(&self, sql: &str, values: &[Value]) -> Result<usize> {
        self.prepare(sql)?.run(values)
    }

    pub fn rows<T>(&self, sql: &str, values: &[Value], read: impl FnMut(&Row) -> Result<T>) -> Result<Vec<T>> {
        self.prepare(sql)?.rows(values, read)
    }

    pub fn last_id(&self) -> i64 {
        // SAFETY: the connection is open.
        unsafe { sqlite3_last_insert_rowid(self.raw) }
    }

    /// All of `work` or, after an error, none of it.
    pub fn transaction<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        self.batch("BEGIN IMMEDIATE")?;
        let result = work().and_then(|value| self.batch("COMMIT").map(|()| value));
        if result.is_err() {
            // SQLite may already have rolled back by itself, so a failure here means nothing.
            let _ = self.batch("ROLLBACK");
        }
        result
    }
}

pub struct Statement<'a> {
    connection: &'a Connection,
    raw: Stmt,
}

impl Drop for Statement<'_> {
    fn drop(&mut self) {
        // SAFETY: made by `prepare` and freed once.
        unsafe { sqlite3_finalize(self.raw) };
    }
}

impl Statement<'_> {
    fn bind(&mut self, values: &[Value]) -> Result<()> {
        // SAFETY: the statement is live. Text is passed with its length and copied by SQLite.
        unsafe {
            if sqlite3_bind_parameter_count(self.raw) != values.len() as c_int {
                return Err(Error::Database("wrong number of values; this is a bug".into()));
            }
            for (at, value) in (1..).zip(values) {
                self.connection.check(match value {
                    Value::Null => sqlite3_bind_null(self.raw, at),
                    Value::Whole(n) => sqlite3_bind_int64(self.raw, at, *n),
                    Value::Real(n) => sqlite3_bind_double(self.raw, at, *n),
                    Value::Text(text) => {
                        let length =
                            c_int::try_from(text.len()).map_err(|_| Error::Database("text is too long".into()))?;
                        sqlite3_bind_text(self.raw, at, text.as_ptr().cast(), length, COPY)
                    }
                })?;
            }
        }
        Ok(())
    }

    pub fn run(&mut self, values: &[Value]) -> Result<usize> {
        self.rows(values, |_| Ok(()))?;
        // SAFETY: the connection is open.
        Ok(unsafe { sqlite3_changes(self.connection.raw) } as usize)
    }

    pub fn rows<T>(&mut self, values: &[Value], mut read: impl FnMut(&Row) -> Result<T>) -> Result<Vec<T>> {
        self.bind(values)?;
        let mut list = Vec::new();
        let result = loop {
            // SAFETY: the statement is live and bound.
            match unsafe { sqlite3_step(self.raw) } {
                ROW => match read(&Row { raw: self.raw, _statement: PhantomData }) {
                    Ok(item) => list.push(item),
                    Err(error) => break Err(error),
                },
                DONE => break Ok(()),
                _ => break Err(self.connection.problem()),
            }
        };
        // SAFETY: as above. It repeats the error already taken, if any.
        unsafe { sqlite3_reset(self.raw) };
        result.map(|()| list)
    }
}

/// The current row. Columns count from zero.
pub struct Row<'a> {
    raw: Stmt,
    _statement: PhantomData<&'a ()>,
}

impl Row<'_> {
    fn has(&self, at: c_int) -> bool {
        // SAFETY: the statement is on a row, and the column is checked before it is used.
        unsafe { (0..sqlite3_column_count(self.raw)).contains(&at) && sqlite3_column_type(self.raw, at) != NULL_TYPE }
    }

    /// Zero for a null.
    pub fn whole(&self, at: c_int) -> i64 {
        // SAFETY: `has` checked the column.
        if self.has(at) { unsafe { sqlite3_column_int64(self.raw, at) } } else { 0 }
    }

    /// For columns that hold a smaller number than SQLite can.
    pub fn small<T: TryFrom<i64>>(&self, at: c_int) -> Result<T> {
        self.whole(at).try_into().map_err(|_| Error::Database("a stored number is out of range".into()))
    }

    pub fn maybe_whole(&self, at: c_int) -> Option<i64> {
        self.has(at).then(|| self.whole(at))
    }

    pub fn maybe_real(&self, at: c_int) -> Option<f64> {
        // SAFETY: `has` checked the column.
        self.has(at).then(|| unsafe { sqlite3_column_double(self.raw, at) })
    }

    pub fn maybe_text(&self, at: c_int) -> Option<String> {
        if !self.has(at) {
            return None;
        }
        // SAFETY: `has` checked the column. The bytes stay valid until the next step, and are copied.
        unsafe {
            let start = sqlite3_column_text(self.raw, at);
            let length = sqlite3_column_bytes(self.raw, at);
            if start.is_null() || length < 0 {
                return None;
            }
            Some(String::from_utf8_lossy(std::slice::from_raw_parts(start, length as usize)).into_owned())
        }
    }

    pub fn text(&self, at: c_int) -> String {
        self.maybe_text(at).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_come_back_as_stored() {
        let db = Connection::open(Path::new(":memory:")).unwrap();
        db.batch("CREATE TABLE t (a, b, c, d)").unwrap();
        let text = "'; DROP TABLE t; -- é🦀";
        db.run("INSERT INTO t VALUES (?1, ?2, ?3, ?4)", values![i64::MIN, 1.5, text, None::<i64>]).unwrap();
        let rows = db
            .rows("SELECT * FROM t", &[], |r| {
                Ok((r.whole(0), r.maybe_real(1), r.text(2), r.maybe_whole(3), r.maybe_text(3), r.maybe_text(99)))
            })
            .unwrap();
        assert_eq!(rows, [(i64::MIN, Some(1.5), text.to_string(), None, None, None)]);
        assert!(db.run("SELECT ?1", &[]).is_err() && db.batch("nonsense").is_err());
    }

    #[test]
    fn a_failed_transaction_leaves_nothing() {
        let db = Connection::open(Path::new(":memory:")).unwrap();
        db.batch("CREATE TABLE t (a UNIQUE)").unwrap();
        let result = db.transaction(|| {
            db.run("INSERT INTO t VALUES (1)", &[])?;
            db.run("INSERT INTO t VALUES (1)", &[])
        });
        assert!(result.is_err());
        assert_eq!(db.rows("SELECT COUNT(*) FROM t", &[], |r| Ok(r.whole(0))).unwrap(), [0]);
        db.transaction(|| db.run("INSERT INTO t VALUES (1)", &[])).unwrap();
    }
}
