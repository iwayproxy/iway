use anyhow::Result;
use bytes::BufMut;

pub mod connect;
pub mod fin;
pub mod heart;
pub mod psh;
pub mod settings;
pub mod syn;
pub mod synack;
pub mod update_padding;
pub mod waste;

use crate::protocol::anytls::address::Address;
use crate::protocol::anytls::frame::{CommandType, Frame};

#[allow(dead_code)]
#[derive(Debug)]
pub enum Command {
    Waste(Vec<u8>),
    SYN {
        stream_id: u32,
        addr: Address,
    },
    PSH {
        stream_id: u32,
        data: Vec<u8>,
    },
    FIN {
        stream_id: u32,
    },
    Settings(String),
    Alert(String),
    UpdatePaddingScheme(String),
    SYNACK {
        stream_id: u32,
        data: Option<Vec<u8>>,
    },
    HeartRequest,
    HeartResponse,
    ServerSettings(String),
}

#[allow(dead_code)]
impl Command {
    pub fn from_frame(f: Frame) -> Result<Self> {
        match f.command {
            CommandType::Waste => {
                let w = waste::WasteCommand::from_frame(f)?;
                Ok(Command::Waste(w.data))
            }
            CommandType::SYN => {
                let s = syn::SynCommand::from_frame(f)?;
                Ok(Command::SYN {
                    stream_id: s.stream_id,
                    addr: s.addr,
                })
            }
            CommandType::PSH => {
                let p = psh::PshCommand::from_frame(f)?;
                Ok(Command::PSH {
                    stream_id: p.stream_id,
                    data: p.data,
                })
            }
            CommandType::FIN => {
                let fin = fin::FinCommand::from_frame(f)?;
                Ok(Command::FIN {
                    stream_id: fin.stream_id,
                })
            }
            CommandType::Settings => {
                let s = settings::SettingsCommand::from_bytes(f.data)?;
                Ok(Command::Settings(s.body))
            }
            CommandType::Alert => Ok(Command::Alert(
                String::from_utf8_lossy(&f.data).into_owned(),
            )),
            CommandType::UpdatePaddingScheme => {
                let u = update_padding::UpdatePaddingCommand::from_bytes(f.data)?;
                Ok(Command::UpdatePaddingScheme(u.body))
            }
            CommandType::SYNACK => Ok(Command::SYNACK {
                stream_id: f.stream_id,
                data: if f.data.is_empty() {
                    None
                } else {
                    Some(f.data)
                },
            }),
            CommandType::HeartRequest => Ok(Command::HeartRequest),
            CommandType::HeartResponse => Ok(Command::HeartResponse),
            CommandType::ServerSettings => Ok(Command::ServerSettings(
                String::from_utf8_lossy(&f.data).into_owned(),
            )),
        }
    }

    pub fn to_frame(&self) -> Frame {
        match self {
            Command::Waste(data) => Frame {
                command: CommandType::Waste,
                stream_id: 0,
                data: data.clone(),
            },
            Command::SYN { stream_id, addr: _ } => Frame {
                command: CommandType::SYN,
                stream_id: *stream_id,
                data: vec![],
            },
            Command::PSH { stream_id, data } => Frame {
                command: CommandType::PSH,
                stream_id: *stream_id,
                data: data.clone(),
            },
            Command::FIN { stream_id } => Frame {
                command: CommandType::FIN,
                stream_id: *stream_id,
                data: vec![],
            },
            Command::Settings(s) => Frame {
                command: CommandType::Settings,
                stream_id: 0,
                data: s.as_bytes().to_vec(),
            },
            Command::Alert(s) => Frame {
                command: CommandType::Alert,
                stream_id: 0,
                data: s.as_bytes().to_vec(),
            },
            Command::UpdatePaddingScheme(s) => Frame {
                command: CommandType::UpdatePaddingScheme,
                stream_id: 0,
                data: s.as_bytes().to_vec(),
            },
            Command::SYNACK { stream_id, data } => Frame {
                command: CommandType::SYNACK,
                stream_id: *stream_id,
                data: data.clone().unwrap_or_default(),
            },
            Command::HeartRequest => Frame {
                command: CommandType::HeartRequest,
                stream_id: 0,
                data: vec![],
            },
            Command::HeartResponse => Frame {
                command: CommandType::HeartResponse,
                stream_id: 0,
                data: vec![],
            },
            Command::ServerSettings(s) => Frame {
                command: CommandType::ServerSettings,
                stream_id: 0,
                data: s.as_bytes().to_vec(),
            },
        }
    }

    pub fn write_to<B: BufMut>(&self, buf: &mut B) {
        let f = self.to_frame();
        f.write_to(buf);
    }
}
