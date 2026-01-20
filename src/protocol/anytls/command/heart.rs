#[allow(dead_code)]
pub enum HeartCommand {
    Request,
    Response,
}

#[allow(dead_code)]
impl HeartCommand {
    pub fn request() -> Self {
        HeartCommand::Request
    }

    pub fn response() -> Self {
        HeartCommand::Response
    }
}
