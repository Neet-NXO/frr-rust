//! Operational commands.

use crate::run::Pim;
use module_api::CmdError;

impl<const V6: bool> Pim<V6> {
    pub fn exec(&mut self, _line: &str) -> Result<String, CmdError> {
        Err(CmdError::Unknown)
    }
}
