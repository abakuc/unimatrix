// Shared reviewed replay profile; no execution or authority is granted here.
export const processLimits = ['--as=4294967296','--cpu=30','--fsize=8388608','--nofile=128','--nproc=256'];

export function replayProfile(toolchain, which) {
  const profile = ['--unshare-all','--die-with-parent','--new-session','--clearenv'];
for (const path of ['/usr','/lib','/lib64']) profile.push('--ro-bind',path,path);
profile.push('--dir','/home','--dir','/root','--dir','/run/user','--dir','/var',
  '--symlink','usr/bin','/bin','--proc','/proc','--dev','/dev',
  '--size','67108864','--tmpfs','/tmp','--ro-bind',toolchain,'/toolchain',
  '--dir','/support','--ro-bind',which,'/support/which',
  '--setenv','PATH','/support:/toolchain/bin:/usr/bin:/bin','--setenv','HOME','/tmp','--setenv','LANG','C.UTF-8',
  '--setenv','LEAN_NUM_THREADS','1','--setenv','LEAN_STACK_SIZE_KB','65536');
  return profile;
}
