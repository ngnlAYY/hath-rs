//! 画廊下载器：把用户在网站上排进队列的画廊下载到本地。对应官方客户端的 GalleryDownloader。

mod downloader;
mod meta;

pub(crate) use downloader::Downloader;

#[cfg(test)]
mod tests;
