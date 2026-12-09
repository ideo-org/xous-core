use xous::MessageEnvelope;

use crate::{CommonEnv, ShellCmdApi};

pub struct HumbledCmd {
    enclave: humbled_bao_xous::DabaoConsoleEnclave,
}

impl HumbledCmd {
    pub fn new() -> Self {
        let seed: Option<[u8; 32]> = None; // Provisioned via CompleteOnboarding TRNG inside RRAM/SRAM
        Self {
            enclave: humbled_bao_xous::DabaoConsoleEnclave::with_seed_or_ephemeral(seed, &[]),
        }
    }
}

impl<'a> ShellCmdApi<'a> for HumbledCmd {
    cmd_api!(humbled);

    fn process(&mut self, args: String, env: &mut CommonEnv) -> Result<Option<String>, xous::Error> {
        let mut hw_words = [0u32; 4];
        for slot in hw_words.iter_mut() {
            *slot = env.trng.get_u32().unwrap_or(0);
        }
        let reply = humbled_bao_xous::dispatch_humbled_line(&mut self.enclave, args.trim(), &hw_words);
        Ok(Some(reply))
    }

    fn callback(
        &mut self,
        _msg: &MessageEnvelope,
        _env: &mut CommonEnv,
    ) -> Result<Option<String>, xous::Error> {
        Ok(None)
    }
}
